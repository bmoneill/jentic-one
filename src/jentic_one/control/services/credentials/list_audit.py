"""Audit rows for agents listing credentials, at most one per agent per hour.

``GET /credentials`` runs on almost every console page, so reads are not
audited in general. An agent listing credentials is different: with
``owner:credentials:read`` (a default agent grant) it sees every credential
its owner holds. Each agent gets at most one ``list_credentials`` row and one
``list_credentials_denied`` row per hour. A row therefore means "at least
once in the hour from ``occurred_at``". Its ``request_id`` points at the first
such request's log lines, and the access log has the rest.

The hourly claim lives in the shared state backend: with Redis it holds
across the cluster, with the memory backend only within one process, so each
process can write its own row per hour.
"""

from __future__ import annotations

import structlog

from jentic_one.shared.audit import AuditAction, AuditTargetType, record_audit_best_effort
from jentic_one.shared.auth.identity import Identity
from jentic_one.shared.auth.permission_catalog import (
    CREDENTIALS_READ,
    ORG_ADMIN,
    OWNER_CREDENTIALS_READ,
    compute_effective,
)
from jentic_one.shared.context import Context
from jentic_one.shared.logging import request_id_ctx
from jentic_one.shared.models import ActorType

logger = structlog.get_logger(__name__)

CREDENTIAL_LIST_AUDIT_WINDOW_S = 3600.0
# A claim whose audit write failed is overwritten with this short TTL, so the
# next list call (after it lapses) tries again instead of waiting out the hour.
_RETRY_AFTER_FAILED_WRITE_S = 1.0
_KEY_PREFIX = "audit-credential-list"


def _granting_permission(identity: Identity) -> str | None:
    """The broadest permission that let the caller list credentials, if any."""
    held = compute_effective(set(identity.permissions))
    for permission in (ORG_ADMIN, OWNER_CREDENTIALS_READ, CREDENTIALS_READ):
        if permission in held:
            return permission
    return None


async def record_agent_credential_list(ctx: Context, identity: Identity, *, allowed: bool) -> None:
    """Audit an agent's ``GET /credentials``, once per agent and outcome per hour.

    Users are not audited (the console lists credentials on most pages). A
    state backend that is full or unreachable never hides a read: the row is
    written anyway.
    """
    if identity.actor_type != ActorType.AGENT or not identity.sub:
        return
    action = AuditAction.LIST_CREDENTIALS if allowed else AuditAction.LIST_CREDENTIALS_DENIED
    key = f"{_KEY_PREFIX}:{identity.sub}:{action}"
    backend = ctx.state_backend
    try:
        claimed = await backend.set_if_absent(key, b"1", ttl_s=CREDENTIAL_LIST_AUDIT_WINDOW_S)
    except Exception:
        logger.warning("credential_list_audit_claim_failed", action=str(action), exc_info=True)
        claimed = True
    if not claimed:
        return

    written = await record_audit_best_effort(
        ctx,
        action=action,
        target_type=AuditTargetType.AGENT,
        target_id=identity.sub,
        actor_type=identity.actor_type,
        actor_id=identity.sub,
        after={"permission": _granting_permission(identity)},
        request_id=request_id_ctx.get() or None,
        origin=identity.origin.value,
    )
    if not written:
        try:
            await backend.set(key, b"0", ttl_s=_RETRY_AFTER_FAILED_WRITE_S)
        except Exception:
            logger.warning("credential_list_audit_release_failed", exc_info=True)
