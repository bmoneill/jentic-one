"""Integration tests for the hourly audit row of an agent listing credentials.

``GET /credentials`` by an agent writes at most one ``list_credentials`` row
and one ``list_credentials_denied`` row per agent per hour, keyed in the shared
state backend. Users are never audited for it. A state backend that cannot
answer never hides a read, and a claim whose audit write failed is released so
a later call writes the row.
"""

from __future__ import annotations

from typing import Any
from uuid import uuid4

import httpx
import pytest
from fastapi import FastAPI, Request
from jentic.problem_details import Unauthorized
from sqlalchemy import select

from jentic_one.admin.core.schema.audit import AuditEntry
from jentic_one.control.services.credentials import list_audit
from jentic_one.control.web.app import create_app
from jentic_one.shared.auth.identity import Identity
from jentic_one.shared.context import Context
from jentic_one.shared.models import ActorType
from jentic_one.shared.models.audit import AuditAction, AuditTargetType

pytestmark = pytest.mark.integration


def _app(ctx: Context, identities: dict[str, Identity]) -> FastAPI:
    async def _verify_token(credential: str, request: Request) -> Identity:
        if credential not in identities:
            raise Unauthorized(detail="bad", instance=request.url.path, type="unauthorized")
        return identities[credential]

    app = create_app(ctx)
    app.state.verify_token = _verify_token
    return app


def _agent(*permissions: str) -> Identity:
    return Identity(
        sub=f"agnt_listaudit_{uuid4().hex[:12]}",
        actor_type=ActorType.AGENT,
        permissions=list(permissions),
    )


async def _list(app: FastAPI, token: str, times: int = 1) -> list[httpx.Response]:
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        return [
            await client.get("/credentials", headers={"Authorization": f"Bearer {token}"})
            for _ in range(times)
        ]


async def _rows(ctx: Context, actor_id: str) -> list[AuditEntry]:
    async with ctx.admin_db.session() as session:
        result = await session.execute(
            select(AuditEntry)
            .where(AuditEntry.actor_id == actor_id)
            .order_by(AuditEntry.occurred_at, AuditEntry.id)
        )
        return list(result.scalars())


@pytest.mark.parametrize(
    ("permission", "recorded"),
    [
        ("owner:credentials:read", "owner:credentials:read"),
        ("credentials:read", "credentials:read"),
        # ``owner:resources:read`` (a default agent grant) implies the owner read.
        ("owner:resources:read", "owner:credentials:read"),
    ],
)
async def test_agent_list_is_audited_once_per_hour(
    integration_context: Context, permission: str, recorded: str
) -> None:
    agent = _agent(permission)
    app = _app(integration_context, {"agent": agent})

    responses = await _list(app, "agent", times=3)

    assert [r.status_code for r in responses] == [200, 200, 200]
    (row,) = await _rows(integration_context, agent.sub)
    assert row.action == AuditAction.LIST_CREDENTIALS
    assert (row.target_type, row.target_id) == (AuditTargetType.AGENT, agent.sub)
    assert row.actor_type == ActorType.AGENT
    assert row.after == {"permission": recorded}
    assert row.request_id == responses[0].headers["x-request-id"]


async def test_refused_agent_list_is_audited_once_per_hour(integration_context: Context) -> None:
    refused = _agent()
    app = _app(integration_context, {"refused": refused})

    responses = await _list(app, "refused", times=2)

    assert [r.status_code for r in responses] == [403, 403]
    (row,) = await _rows(integration_context, refused.sub)
    assert row.action == AuditAction.LIST_CREDENTIALS_DENIED
    assert row.after == {"permission": None}


async def test_allowed_and_refused_lists_are_throttled_apart(
    integration_context: Context,
) -> None:
    # Same agent id, permission granted later: the refusal's claim must not
    # swallow the first successful list.
    sub = f"agnt_listaudit_{uuid4().hex[:12]}"
    before = Identity(sub=sub, actor_type=ActorType.AGENT, permissions=[])
    after = Identity(sub=sub, actor_type=ActorType.AGENT, permissions=["credentials:read"])
    app = _app(integration_context, {"before": before, "after": after})

    assert [r.status_code for r in await _list(app, "before")] == [403]
    assert [r.status_code for r in await _list(app, "after")] == [200]

    actions = [row.action for row in await _rows(integration_context, sub)]
    assert actions == [AuditAction.LIST_CREDENTIALS_DENIED, AuditAction.LIST_CREDENTIALS]


async def test_user_list_is_not_audited(integration_context: Context) -> None:
    user = Identity(
        sub=f"usr_listaudit_{uuid4().hex[:12]}",
        email="lister@example.test",
        actor_type=ActorType.USER,
        permissions=["credentials:read"],
    )
    nobody = Identity(
        sub=f"usr_listaudit_{uuid4().hex[:12]}",
        email="nobody@example.test",
        actor_type=ActorType.USER,
        permissions=[],
    )
    app = _app(integration_context, {"user": user, "nobody": nobody})

    assert [r.status_code for r in await _list(app, "user")] == [200]
    assert [r.status_code for r in await _list(app, "nobody")] == [403]
    assert await _rows(integration_context, user.sub) == []
    assert await _rows(integration_context, nobody.sub) == []


async def test_unavailable_state_backend_still_audits(
    integration_context: Context, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def _unavailable(*_: Any, **__: Any) -> bool:
        raise ConnectionError("state backend down")

    monkeypatch.setattr(integration_context.state_backend, "set_if_absent", _unavailable)
    agent = _agent("credentials:read")
    app = _app(integration_context, {"agent": agent})

    assert [r.status_code for r in await _list(app, "agent", times=2)] == [200, 200]
    # No claim can be kept, so every list is audited rather than none.
    assert len(await _rows(integration_context, agent.sub)) == 2


async def test_failed_audit_write_releases_the_hourly_claim(
    integration_context: Context, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def _failed(*_: Any, **__: Any) -> bool:
        return False

    monkeypatch.setattr(list_audit, "record_audit_best_effort", _failed)
    agent = _agent("credentials:read")
    app = _app(integration_context, {"agent": agent})

    assert [r.status_code for r in await _list(app, "agent")] == [200]

    key = f"audit-credential-list:{agent.sub}:{AuditAction.LIST_CREDENTIALS}"
    # The claim now holds the short retry marker, not the hour-long one.
    assert await integration_context.state_backend.get(key) == b"0"
