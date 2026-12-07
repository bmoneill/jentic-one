"""Filing a held call: the policy decision point's answer when a call needs a human.

A call is held when a require-approval rule matches or when the agent's binding
has ended and may be renewed. Filing writes the held job, its approval row and
the ``execution.approval_requested`` event in one admin-DB transaction; only
the policy side does so. The broker (the PEP) seals the request it wants kept
with its own platform key and hands the PDP that opaque payload, so filing
never reads a request it cannot decrypt, and never touches credential material.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from functools import partial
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
    compute_execution_fingerprint,
    file_hold,
    review_page_path,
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
    """A call to hold, as the broker (the PEP) holds it: with the request in the clear.

    ``payload`` is the broker's sealed copy of the request (opaque to the
    policy side). ``ended`` is the 403 for a binding whose policy has ended:
    the hold is then a ``grant_renewal`` its reviewer can answer by
    re-granting the binding. :meth:`filing` is what the policy side is told.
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

    def filing(self, *, review_base: str) -> HoldFiling:
        """What the policy side needs to file this hold, and no more.

        The request's body, headers, cookie and query stay with the broker; a
        fingerprint of them, which only decides whether an identical request
        already has a hold, goes instead of them. ``review_base`` is the
        origin the broker was reached on, for review links when the
        deployment configures none.
        """
        parsed = urlparse(self.upstream_url)
        return HoldFiling(
            identity=self.identity,
            credential_id=self.credential_id,
            matched_rule_id=self.matched_rule_id,
            api_vendor=self.api_vendor,
            api_name=self.api_name,
            api_version=self.api_version,
            operation_id=self.operation_id,
            method=self.method,
            path=parsed.path,
            fingerprint=compute_execution_fingerprint(
                agent_id=self.identity.sub,
                credential_id=self.credential_id,
                method=self.method,
                path=parsed.path,
                query=parsed.query,
                upstream_url=self.upstream_url,
                body=self.body,
                headers=self.headers,
                cookie=self.cookie,
            ),
            trace_id=self.trace_id,
            execution_id=self.execution_id,
            payload=self.payload,
            instance=self.instance,
            ended=self.ended,
            review_base=review_base,
        )


@dataclass(frozen=True, slots=True)
class HoldFiling:
    """What the policy decision point is asked to file: a held call, without its contents.

    The sealed ``payload`` is opaque to the policy side, which stores it and
    never reads it; ``fingerprint`` stands for the request's contents.
    """

    identity: Identity
    credential_id: str
    matched_rule_id: str | None
    api_vendor: str
    api_name: str
    api_version: str
    operation_id: str | None
    method: str
    path: str
    fingerprint: str
    trace_id: str | None
    execution_id: str
    payload: dict[str, Any]
    instance: str
    ended: CredentialBindingExpiredError | None = None
    review_base: str = ""


@dataclass(frozen=True, slots=True)
class FiledHold:
    """The hold the policy side filed (or joined), and where its reviewer goes."""

    hold: HoldOutcome
    review_url: str


def review_link(ctx: Context, approval_id: str, *, fallback_base: str) -> str:
    """Absolute URL of the approval's review page in the web UI.

    The UI is served under ``/app`` beside the admin API, so the admin API's
    public origin (``broker.jobs_api_base_url``) wins, then this deployment's
    ``server.public_base_url``, then ``fallback_base``, the origin the request
    reached the broker on (a combined deployment). The URL carries no
    credential: the reviewer signs in.
    """
    base = ctx.config.broker.jobs_api_base_url or ctx.config.server.public_base_url
    return f"{(base or fallback_base).rstrip('/')}{review_page_path(approval_id)}"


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


async def file_held_call(ctx: Context, hold: HoldFiling) -> FiledHold:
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
    pending review's link).
    """
    identity = hold.identity
    ended = hold.ended
    kind = HeldExecutionKind.GRANT_RENEWAL if ended is not None else HeldExecutionKind.EXECUTION
    cfg = ctx.config.held_executions
    path = hold.path
    review_url = partial(review_link, ctx, fallback_base=hold.review_base)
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
                fingerprint=hold.fingerprint,
                body=None,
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
    return FiledHold(hold=filed, review_url=link)
