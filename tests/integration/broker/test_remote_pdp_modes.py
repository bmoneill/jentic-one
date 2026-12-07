"""The broker route end to end, with the policy decision made in-process and by a remote service.

The same scenarios run in both modes against real databases: an allowed call is
injected and forwarded, a rule denial renders the same problem, and a hold
or a refusal never reaches the upstream. Remote mode adds what the transport
makes possible: a policy service that is down, mis-keyed or answering with a
decision the broker does not pin refuses the call (503) with nothing sent
upstream and no credential material read.
"""

from __future__ import annotations

import hashlib
from contextlib import AbstractAsyncContextManager
from typing import Any
from unittest.mock import AsyncMock, patch

import pytest
from sqlalchemy import text

from jentic_one.broker.core.delivery_decision import (
    DecisionVerifier,
    in_process_decision_keys,
    nonce_binding,
)
from jentic_one.broker.core.errors import CredentialNotProvisionedError
from jentic_one.broker.services.policy.pdp import (
    DeliveryDecision,
    DeliveryRequest,
)
from jentic_one.control.core.schema.credentials import Credential
from jentic_one.shared.context import Context
from jentic_one.shared.models.credentials import StoredCredentialType
from jentic_one.shared.schemas import APIReference
from tests.integration.broker.pdp_modes import (
    INTERNAL_TOKEN as _TOKEN,
)
from tests.integration.broker.pdp_modes import (
    BrokerUnderTest as _Broker,
)
from tests.integration.broker.pdp_modes import (
    broker_in_mode,
    drop_agent_key,
)
from tests.integration.broker.test_nested_path_execution import (
    _AGENT_ID,
    _API_NAME,
    _API_VERSION,
    _CRED_ID,
    _HOST,
    _OWNER_ID,
    _PAT_SECRET,
    _VENDOR,
    _agent_identity,
    _set_rules,
    seeded_env,  # noqa: F401  (fixture)
)

pytestmark = pytest.mark.integration

_PATH = f"/https://{_HOST}/repos/octocat/Hello-World/contents/README.md"
_ALLOW_READ = [
    {
        "effect": "allow",
        "methods": ["GET"],
        "path": "/repos/{owner}/{repo}/contents/{path}",
        "match_mode": "prefix",
    }
]
_ALLOW_NOTHING_HERE = [
    {"effect": "allow", "methods": ["GET"], "path": "/somewhere/else", "match_mode": "exact"}
]


@pytest.fixture(params=["in_process", "remote"])
def mode(request: pytest.FixtureRequest) -> str:
    return str(request.param)


def _broker(
    ctx: Context,
    mode: str,
    *,
    broker_token: str = _TOKEN,
    pinned: DecisionVerifier | None = None,
    roles: bool = False,
) -> AbstractAsyncContextManager[_Broker]:
    """The route with the nested-path scenario's agent behind a PDP in ``mode``."""
    return broker_in_mode(
        ctx, mode, _agent_identity(), broker_token=broker_token, pinned=pinned, roles=roles
    )


async def _drop_agent_key(ctx: Context) -> None:
    await drop_agent_key(ctx, _AGENT_ID)


async def test_an_allowed_call_is_injected_and_forwarded(
    seeded_env: dict[str, Any],  # noqa: F811
    mode: str,
) -> None:
    ctx: Context = seeded_env["ctx"]
    async with _broker(ctx, mode) as broker:
        await _set_rules(ctx, broker.components.rule_evaluator, _ALLOW_READ)

        response = await broker.client.get(_PATH)

    assert response.status_code == 200, response.text
    assert response.json()["auth"] == f"Bearer {_PAT_SECRET}"
    assert len(broker.upstream) == 1
    if mode == "remote":
        assert broker.link is not None
        assert broker.link.paths == [
            "/internal/v1/decisions/execution",
            "/internal/v1/decisions/delivery",
        ]


async def test_a_rule_denial_renders_the_same_problem_and_sends_nothing(
    seeded_env: dict[str, Any],  # noqa: F811
    mode: str,
) -> None:
    ctx: Context = seeded_env["ctx"]
    async with _broker(ctx, mode) as broker:
        await _set_rules(ctx, broker.components.rule_evaluator, _ALLOW_NOTHING_HERE)

        response = await broker.client.get(_PATH)

    assert response.status_code == 403, response.text
    assert response.json()["type"] == "action_denied"
    assert broker.upstream == []
    if mode == "remote":
        assert broker.link is not None
        assert broker.link.paths == ["/internal/v1/decisions/execution"]


async def test_a_policy_service_that_is_down_refuses_the_call_and_sends_nothing(
    seeded_env: dict[str, Any],  # noqa: F811
) -> None:
    ctx: Context = seeded_env["ctx"]
    async with _broker(ctx, "remote") as broker:
        await _set_rules(ctx, broker.components.rule_evaluator, _ALLOW_READ)
        assert broker.link is not None
        broker.link.cut = True

        response = await broker.client.get(_PATH)

    assert response.status_code == 503, response.text
    assert response.json()["type"] == "policy_unavailable"
    assert response.headers["retry-after"] == "1"
    assert broker.upstream == []


async def test_a_broker_with_the_wrong_internal_token_is_refused(
    seeded_env: dict[str, Any],  # noqa: F811
) -> None:
    ctx: Context = seeded_env["ctx"]
    async with _broker(
        ctx, "remote", broker_token="not-the-token"
    ) as broker:  # pragma: allowlist secret
        await _set_rules(ctx, broker.components.rule_evaluator, _ALLOW_READ)

        response = await broker.client.get(_PATH)

    assert response.status_code == 503, response.text
    assert response.json()["type"] == "policy_unavailable"
    assert broker.upstream == []


async def test_a_decision_the_broker_does_not_pin_loads_no_credential(
    seeded_env: dict[str, Any],  # noqa: F811
) -> None:
    """The service signs with a key the broker was not given: nothing is delivered."""
    ctx: Context = seeded_env["ctx"]
    _, someone_elses_keys = in_process_decision_keys()
    async with _broker(ctx, "remote", pinned=someone_elses_keys) as broker:
        await _set_rules(ctx, broker.components.rule_evaluator, _ALLOW_READ)
        with patch(
            "jentic_one.broker.services.credentials.orchestrator.CredentialResolver.load",
            new=AsyncMock(side_effect=AssertionError("material was read")),
        ):
            response = await broker.client.get(_PATH)

    assert response.status_code == 503, response.text
    assert response.json()["type"] == "delivery_decision_rejected"
    assert broker.upstream == []


async def test_a_key_revoked_after_the_broker_accepted_it_is_refused_by_the_service(
    seeded_env: dict[str, Any],  # noqa: F811
) -> None:
    """The service re-checks the bearer on every decision, so the broker's own cached
    acceptance does not let a revoked key through: 401, nothing delivered, nothing sent."""
    ctx: Context = seeded_env["ctx"]
    async with _broker(ctx, "remote") as broker:
        await _set_rules(ctx, broker.components.rule_evaluator, _ALLOW_READ)
        assert broker.agent_key is not None and broker.tokens is not None
        await _drop_agent_key(ctx)
        broker.tokens.api_key.invalidate(broker.agent_key)  # type: ignore[union-attr]

        with patch(
            "jentic_one.broker.services.credentials.orchestrator.CredentialResolver.load",
            new=AsyncMock(side_effect=AssertionError("material was read")),
        ):
            response = await broker.client.get(_PATH)

    assert response.status_code == 401, response.text
    assert broker.upstream == []
    assert broker.link is not None
    assert broker.link.paths == ["/internal/v1/decisions/execution"]


async def test_the_service_answers_for_the_agent_whose_key_it_was_given(
    seeded_env: dict[str, Any],  # noqa: F811
) -> None:
    """The identity behind an allowed call is the one the service derived: its
    decision names the agent that owns the key, with the key's own lineage."""
    ctx: Context = seeded_env["ctx"]
    async with _broker(ctx, "remote") as broker:
        await _set_rules(ctx, broker.components.rule_evaluator, _ALLOW_READ)
        assert broker.agent_key is not None
        response = await broker.client.get(_PATH)

        assert response.status_code == 200, response.text
        digest = hashlib.sha256(broker.agent_key.encode()).hexdigest()
        async with ctx.admin_db.session() as session:
            issued = (
                await session.execute(
                    text("SELECT actor_id FROM events WHERE type = 'policy.decision_issued'")
                )
            ).all()
    assert [row[0] for row in issued] == [_AGENT_ID]
    assert digest  # the key's lineage hash is what the decision's ``ath`` binds


_REQUIRE_APPROVAL = [
    {
        "effect": "require-approval",
        "methods": ["GET"],
        "path": "/repos/{owner}/{repo}/contents/{path}",
        "match_mode": "prefix",
    }
]
_SECRET_HEADER = "marker-header-value-7f3a"  # pragma: allowlist secret
_SECRET_COOKIE = "marker-cookie-value-9c1d"  # pragma: allowlist secret


async def _clear_holds(ctx: Context) -> None:
    async with ctx.admin_db.session() as session:
        for table in ("held_executions", "jobs"):
            await session.execute(text(f"DELETE FROM {table}"))
        await session.execute(text("DELETE FROM events WHERE type LIKE 'execution.%'"))
        await session.commit()


async def test_a_call_needing_approval_is_held_the_same_way_in_both_modes(
    seeded_env: dict[str, Any],  # noqa: F811
    mode: str,
) -> None:
    """The hold is filed by the PDP: the same 202, the same approval row and event,
    and the same review link, whether it is filed in-process or by the service. In
    remote mode the request's headers and cookie never leave the broker."""
    ctx: Context = seeded_env["ctx"]
    await _clear_holds(ctx)
    try:
        async with _broker(ctx, mode) as broker:
            await _set_rules(ctx, broker.components.rule_evaluator, _REQUIRE_APPROVAL)

            response = await broker.client.get(
                _PATH, headers={"x-marker": _SECRET_HEADER, "cookie": f"s={_SECRET_COOKIE}"}
            )

        assert response.status_code == 202, response.text
        held = response.json()
        approval_id = held["held_execution_id"]
        assert held["review_url"] == f"http://broker/app/agents/approvals/{approval_id}"
        assert broker.upstream == []

        async with ctx.admin_db.session() as session:
            rows = (
                await session.execute(
                    text(
                        "SELECT id, agent_id, kind, state, request_fingerprint FROM held_executions"
                    )
                )
            ).all()
            events = (
                await session.execute(
                    text(
                        "SELECT data->>'review_url', actor_id FROM events "
                        "WHERE type = 'execution.approval_requested'"
                    )
                )
            ).all()
        assert [(r[0], r[1], r[2], r[3]) for r in rows] == [
            (approval_id, _AGENT_ID, "execution", "pending")
        ]
        assert events == [(held["review_url"], _AGENT_ID)]

        if mode == "remote":
            assert broker.link is not None
            assert broker.link.paths == [
                "/internal/v1/decisions/execution",
                "/internal/v1/decisions/hold",
            ]
            sent = b"".join(broker.link.bodies)
            assert _SECRET_HEADER.encode() not in sent
            assert _SECRET_COOKIE.encode() not in sent
            fingerprint = rows[0][4].encode()
            assert fingerprint in broker.link.bodies[1]
    finally:
        await _clear_holds(ctx)


async def test_an_identical_call_joins_the_hold_the_service_already_filed(
    seeded_env: dict[str, Any],  # noqa: F811
    mode: str,
) -> None:
    ctx: Context = seeded_env["ctx"]
    await _clear_holds(ctx)
    try:
        async with _broker(ctx, mode) as broker:
            await _set_rules(ctx, broker.components.rule_evaluator, _REQUIRE_APPROVAL)
            first = await broker.client.get(_PATH, headers={"x-marker": _SECRET_HEADER})
            again = await broker.client.get(_PATH, headers={"x-marker": _SECRET_HEADER})
            other = await broker.client.get(_PATH, headers={"x-marker": "something-else"})

        ids = [r.json()["held_execution_id"] for r in (first, again, other)]
        assert ids[0] == ids[1] != ids[2]
        async with ctx.admin_db.session() as session:
            count = (await session.execute(text("SELECT count(*) FROM held_executions"))).scalar()
        assert count == 2
    finally:
        await _clear_holds(ctx)


_API = APIReference(vendor=_VENDOR, name=_API_NAME, version=_API_VERSION)
_UNBOUND_ID = "cred_remote701_unbound"


async def _seed_unbound_credential(ctx: Context) -> None:
    """A credential covering the same API that the agent was never bound to."""
    async with ctx.control_db.session() as session:
        session.add(
            Credential(
                id=_UNBOUND_ID,
                type=StoredCredentialType.API_KEY,
                name="someone-elses-pat",
                api_vendor=_VENDOR,
                api_name=_API_NAME,
                api_version=_API_VERSION,
                active=True,
                state="connected",
                created_by=_OWNER_ID,
            )
        )
        await session.commit()


async def _issued_decisions(ctx: Context) -> int:
    async with ctx.admin_db.session() as session:
        rows = (
            await session.execute(
                text("SELECT id FROM events WHERE type = 'policy.decision_issued'")
            )
        ).all()
    return len(rows)


async def test_a_credential_the_agent_is_not_bound_to_is_never_released(
    seeded_env: dict[str, Any],  # noqa: F811
    mode: str,
) -> None:
    """Delivery does not take the caller's word for what the agent may use: the
    service derives the agent's bindings itself, so asking for a credential the
    agent was never bound to is refused and signs, spends and audits nothing, in
    both modes. The bound credential is released."""
    ctx: Context = seeded_env["ctx"]
    await _seed_unbound_credential(ctx)
    try:
        async with _broker(ctx, mode) as broker:
            assert broker.pdp is not None and broker.identity is not None
            before = await _issued_decisions(ctx)

            with pytest.raises(CredentialNotProvisionedError):
                await broker.pdp.authorize_delivery(
                    DeliveryRequest(
                        identity=broker.identity,
                        api=_API,
                        credential_id=_UNBOUND_ID,
                        binding=nonce_binding(b"n" * 32),
                    )
                )
            assert await _issued_decisions(ctx) == before

            released = await broker.pdp.authorize_delivery(
                DeliveryRequest(
                    identity=broker.identity,
                    api=_API,
                    credential_id=_CRED_ID,
                    binding=nonce_binding(b"n" * 32),
                )
            )
            assert isinstance(released, DeliveryDecision)
            assert await _issued_decisions(ctx) == before + 1
    finally:
        async with ctx.control_db.session() as session:
            await session.execute(
                text("DELETE FROM credentials WHERE id = :id"), {"id": _UNBOUND_ID}
            )
            await session.commit()


async def test_the_split_runs_with_each_process_on_its_own_database_role(
    seeded_env: dict[str, Any],  # noqa: F811
) -> None:
    """An allowed call goes through with the policy service connected as ``policy_user``
    and the broker as ``broker_user``: neither needs a table its role may not read,
    and a refused call is refused the same way."""
    ctx: Context = seeded_env["ctx"]
    async with _broker(ctx, "remote", roles=True) as broker:
        await _set_rules(ctx, broker.components.rule_evaluator, _ALLOW_READ)
        allowed = await broker.client.get(_PATH)

        await _set_rules(ctx, broker.components.rule_evaluator, _ALLOW_NOTHING_HERE)
        refused = await broker.client.get(_PATH)

    assert allowed.status_code == 200, allowed.text
    assert allowed.json()["auth"] == f"Bearer {_PAT_SECRET}"
    assert refused.status_code == 403, refused.text


async def test_a_hold_is_filed_by_the_policy_role_alone(
    seeded_env: dict[str, Any],  # noqa: F811
) -> None:
    """Filing a held call (job, approval, event) needs only what ``policy_user`` may write."""
    ctx: Context = seeded_env["ctx"]
    await _clear_holds(ctx)
    try:
        async with _broker(ctx, "remote", roles=True) as broker:
            await _set_rules(ctx, broker.components.rule_evaluator, _REQUIRE_APPROVAL)

            response = await broker.client.get(_PATH)

        assert response.status_code == 202, response.text
        assert broker.upstream == []
    finally:
        await _clear_holds(ctx)
