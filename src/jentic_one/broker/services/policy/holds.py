"""Filing a held call: the policy decision point's answer when a call needs a human.

A call is held when a require-approval rule matches or when the agent's binding
has ended and may be renewed. Filing writes the held job, its approval row and
the ``execution.approval_requested`` event in one admin-DB transaction; only
the policy side does so. The broker (the PEP) seals the request it wants kept
with its own platform key and hands the PDP that opaque payload, so filing
never reads a request it cannot decrypt, and never touches credential material.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlparse

import structlog

from jentic_one.broker.core.directives import approval_pending_limit_directive
from jentic_one.broker.core.errors import (
    ApprovalPendingLimitError,
    CredentialBindingExpiredError,
)
from jentic_one.shared.auth.identity import Identity
from jentic_one.shared.context import Context
from jentic_one.shared.events import (
    emit_event_best_effort,
    summary_label,
    summary_text,
    valid_trace_id_or_none,
)
from jentic_one.shared.jobs.hold import (
    HoldOutcome,
    PendingApprovalLimitError,
    RenewalDeniedError,
    RenewalPendingError,
    file_hold,
)
from jentic_one.shared.jobs.hold import agent_name as held_agent_name
from jentic_one.shared.models.actors import ActorType
from jentic_one.shared.models.events import EventSeverity, EventType
from jentic_one.shared.models.held_executions import HeldExecutionKind

logger = structlog.get_logger()


def renewal_is_holdable(
    ctx: Context, identity: Identity, exc: CredentialBindingExpiredError
) -> bool:
    """Whether an ended binding's call can be held for renewal instead of refused.

    Only an agent's call through a binding the selector named and set to hold
    after it ends (``after_expiry`` ``hold``), and only where a held request
    can be kept (the platform keyset encrypts it).
    """
    return (
        identity.actor_type == ActorType.AGENT
        and bool(exc.ended_credential_id)
        and exc.holds_for_renewal
        and ctx.encryption_enabled
    )


@dataclass(frozen=True, slots=True)
class HoldRequest:
    """A call to hold, as the broker hands it to the policy side.

    ``payload`` is the broker's sealed copy of the request (opaque here).
    ``ended`` is the 403 for a binding whose policy has ended: the hold is then
    a ``grant_renewal`` its reviewer can answer by re-granting the binding.
    """

    identity: Identity
    credential_id: str
    matched_rule_id: str | None
    api_vendor: str
    api_name: str
    api_version: str
    operation_id: str | None
    method: str
    upstream_url: str
    body: bytes | None
    headers: Mapping[str, str]
    cookie: str | None
    trace_id: str | None
    execution_id: str
    payload: dict[str, Any]
    instance: str
    ended: CredentialBindingExpiredError | None = None


def renewal_refusal(
    exc: CredentialBindingExpiredError, *, detail: str, extra: dict[str, object]
) -> CredentialBindingExpiredError:
    """The ended binding's 403, saying why no renewal was filed this time."""
    refusal = CredentialBindingExpiredError(
        f"{exc.detail}; {detail}",
        extra={**exc.extra, **extra},
        directive=exc.directive,
        instance=exc.instance,
    )
    refusal.ended_credential_id = exc.ended_credential_id
    refusal.holds_for_renewal = exc.holds_for_renewal
    return refusal


async def file_held_call(
    ctx: Context, hold: HoldRequest, *, review_url: Callable[[str], str]
) -> tuple[HoldOutcome, str]:
    """File (or join) a hold; returns it and its review URL.

    Filing, the approval row and ``execution.approval_requested`` share one
    admin-DB transaction. An identical pending request joins its existing hold
    (even at the cap), and an agent at its pending cap is otherwise denied
    before anything is written. The fingerprint a join matches on includes the
    inbound ``Cookie`` and semantic headers so only semantically identical
    requests join an existing hold.

    A ``grant_renewal`` hold never counts against the pending cap. When the
    binding already has a pending renewal, or a reviewer denied one and nobody
    has renewed it since, the 403 is raised instead, saying which (with the
    pending review's link). ``review_url`` builds the link for an approval id.
    """
    identity = hold.identity
    ended = hold.ended
    kind = HeldExecutionKind.GRANT_RENEWAL if ended is not None else HeldExecutionKind.EXECUTION
    cfg = ctx.config.held_executions
    parsed_url = urlparse(hold.upstream_url)
    path = parsed_url.path
    async with ctx.admin_db.transaction() as session:
        try:
            filed = await file_hold(
                session,
                agent_id=identity.sub,
                actor_type=identity.actor_type.value,
                credential_id=hold.credential_id,
                matched_rule_id=hold.matched_rule_id,
                api_vendor=hold.api_vendor,
                api_name=hold.api_name,
                api_version=hold.api_version,
                operation_id=hold.operation_id,
                method=hold.method,
                path=path,
                query=parsed_url.query,
                upstream_url=hold.upstream_url,
                body=hold.body,
                headers=hold.headers,
                cookie=hold.cookie,
                trace_id=valid_trace_id_or_none(hold.trace_id),
                execution_id=hold.execution_id,
                payload=hold.payload,
                ttl_seconds=cfg.ttl_seconds,
                max_pending=cfg.max_pending_per_agent,
                kind=kind,
            )
        except RenewalPendingError as exc:
            assert ended is not None
            review = review_url(exc.approval_id)
            raise renewal_refusal(
                ended,
                detail=f"a renewal is waiting for review at {review}",
                extra={"held_execution_id": exc.approval_id, "review_url": review},
            ) from exc
        except RenewalDeniedError as exc:
            assert ended is not None
            raise renewal_refusal(
                ended,
                detail=(
                    f"renewing it was denied on {exc.denied_at.strftime('%Y-%m-%d %H:%M UTC')}"
                    " and only the operator can renew it now"
                ),
                extra={"renewal_denied_at": exc.denied_at.isoformat()},
            ) from exc
        except PendingApprovalLimitError as exc:
            raise ApprovalPendingLimitError(
                f"Agent '{identity.sub}' already has {exc.pending} executions pending "
                f"approval (limit {exc.limit})",
                type="approval_pending_limit_reached",
                extra={"pending": exc.pending, "limit": exc.limit},
                directive=approval_pending_limit_directive(pending=exc.pending, limit=exc.limit),
                instance=hold.instance,
            ) from exc
        link = review_url(filed.approval_id)
        if not filed.joined:
            # An identity resolved from a JWT carries no name; read it from the
            # agent row then, so every approval event names the agent alike.
            name = identity.actor_name or await held_agent_name(session, identity.sub)
            agent = summary_label(name, identity.sub)
            summary = f"Agent {agent} wants to {hold.method} {summary_text(path)}"
            if ended is not None:
                summary = (
                    f"Agent {agent}'s access to {hold.api_vendor} has ended; it asks for "
                    f"access to be re-granted for {hold.method} {summary_text(path)}"
                )
            await emit_event_best_effort(
                session,
                type=EventType.EXECUTION_APPROVAL_REQUESTED,
                severity=EventSeverity.WARNING,
                summary=summary,
                requires_action=True,
                trace_id=valid_trace_id_or_none(hold.trace_id),
                execution_id=hold.execution_id,
                job_id=filed.job_id,
                created_by=identity.sub,
                actor_id=identity.sub,
                actor_type=identity.actor_type.value,
                data={
                    "held_execution_id": filed.approval_id,
                    "agent_id": identity.sub,
                    "method": hold.method,
                    "path": path,
                    "api_vendor": hold.api_vendor,
                    "api_name": hold.api_name,
                    "api_version": hold.api_version,
                    "review_url": link,
                    "expires_at": filed.expires_at.isoformat(),
                    "kind": kind.value,
                    **(
                        {
                            "credential_id": hold.credential_id,
                            "expired_reason": ended.extra.get("expired_reason"),
                        }
                        if ended is not None
                        else {}
                    ),
                },
            )

    logger.info(
        "execution_held",
        approval_id=filed.approval_id,
        job_id=filed.job_id,
        joined=filed.joined,
        method=hold.method,
        kind=kind.value,
    )
    return filed, link
