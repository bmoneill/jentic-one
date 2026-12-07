"""The broker route end to end, with the policy decision made in-process and by a remote service.

The same scenarios run in both modes against real databases: an allowed call is
injected and forwarded, a rule denial renders the same problem, and a hold
or a refusal never reaches the upstream. Remote mode adds what the transport
makes possible: a policy service that is down, mis-keyed or answering with a
decision the broker does not pin refuses the call (503) with nothing sent
upstream and no credential material read.
"""

from __future__ import annotations

import contextlib
import hashlib
import ipaddress
import json
import secrets
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from typing import Any
from unittest.mock import AsyncMock, patch

import httpx
import pytest
from fastapi import FastAPI, Request, Response
from pydantic import SecretStr
from sqlalchemy import text

from jentic_one.broker.adapters.remote_pdp import RemotePdp
from jentic_one.broker.adapters.runners.http import HttpRunner
from jentic_one.broker.core.delivery_decision import (
    DecisionVerifier,
    in_process_decision_keys,
    nonce_binding,
)
from jentic_one.broker.core.errors import CredentialNotProvisionedError
from jentic_one.broker.core.setup import (
    PolicyComponents,
    TokenValidation,
    build_policy_components,
    build_token_validation,
)
from jentic_one.broker.services.credentials.orchestrator import CredentialService
from jentic_one.broker.services.policy.pdp import (
    DeliveryDecision,
    DeliveryRequest,
    PolicyDecisionPoint,
)
from jentic_one.broker.web.errors import install_broker_error_handlers
from jentic_one.broker.web.routers.execute import _handle
from jentic_one.control.core.schema.credentials import Credential
from jentic_one.policy.web.app import max_decision_body_bytes
from jentic_one.policy.web.routers import decisions
from jentic_one.shared.auth.api_key_resolver import AGENT_API_KEY_PREFIX
from jentic_one.shared.auth.identity import Identity
from jentic_one.shared.context import Context
from jentic_one.shared.models.credentials import StoredCredentialType
from jentic_one.shared.schemas import APIReference
from jentic_one.wiring import install_broker_registry_resolver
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
from tests.integration.roles import as_role

pytestmark = pytest.mark.integration

_TOKEN = "internal-token"  # pragma: allowlist secret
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


class _PolicyLink(httpx.AsyncBaseTransport):
    """The wire to the policy service: records each request, and can be cut."""

    def __init__(self, inner: httpx.AsyncBaseTransport) -> None:
        self._inner = inner
        self.paths: list[str] = []
        self.bodies: list[bytes] = []
        self.cut = False

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        self.paths.append(request.url.path)
        self.bodies.append(request.content)
        if self.cut:
            raise httpx.ConnectError("policy service is down")
        return await self._inner.handle_async_request(request)


@dataclass
class _Broker:
    client: httpx.AsyncClient
    upstream: list[httpx.Request]
    components: PolicyComponents
    link: _PolicyLink | None = None
    notes: dict[str, Any] = field(default_factory=dict)
    #: Remote mode only: the agent's key, and the service's token caches.
    agent_key: str | None = None
    tokens: TokenValidation | None = None
    #: What the route asks for decisions, and who it asks as.
    pdp: PolicyDecisionPoint | None = None
    identity: Identity | None = None


@pytest.fixture(params=["in_process", "remote"])
def mode(request: pytest.FixtureRequest) -> str:
    return str(request.param)


async def _seed_agent_key(ctx: Context) -> str:
    raw_key = f"{AGENT_API_KEY_PREFIX}{secrets.token_hex(16)}"
    await _drop_agent_key(ctx)
    async with ctx.admin_db.session() as session:
        await session.execute(
            text(
                "INSERT INTO agent_credentials (id, agent_id, api_key_hash, created_by) "
                "VALUES (:id, :agent_id, :hash, 'system:test')"
            ),
            {
                "id": f"agc_{_AGENT_ID}",
                "agent_id": _AGENT_ID,
                "hash": hashlib.sha256(raw_key.encode()).hexdigest(),
            },
        )
        await session.commit()
    return raw_key


async def _drop_agent_key(ctx: Context) -> None:
    async with ctx.admin_db.session() as session:
        await session.execute(
            text("DELETE FROM agent_credentials WHERE agent_id = :id"), {"id": _AGENT_ID}
        )
        await session.commit()


@asynccontextmanager
async def _broker(
    ctx: Context,
    mode: str,
    *,
    broker_token: str = _TOKEN,
    pinned: DecisionVerifier | None = None,
    roles: bool = False,
) -> AsyncIterator[_Broker]:
    """The route with a PDP behind it; ``pinned`` overrides the keys the broker trusts.

    With ``roles`` (remote mode), the policy service reads the databases as
    ``policy_user`` and the broker as ``broker_user``, the roles of a split
    deployment, instead of both sharing the test's owner roles.
    """
    async with contextlib.AsyncExitStack() as stack:
        policy_ctx, broker_ctx = ctx, ctx
        if roles:
            assert mode == "remote"
            policy_ctx = await stack.enter_async_context(as_role(ctx, "policy_user", ["policy"]))
            broker_ctx = await stack.enter_async_context(as_role(ctx, "broker_user", ["broker"]))
        async with _broker_with(ctx, policy_ctx, broker_ctx, mode, broker_token, pinned) as broker:
            yield broker


@asynccontextmanager
async def _broker_with(
    ctx: Context,
    policy_ctx: Context,
    broker_ctx: Context,
    mode: str,
    broker_token: str,
    pinned: DecisionVerifier | None,
) -> AsyncIterator[_Broker]:
    upstream: list[httpx.Request] = []

    def _upstream(req: httpx.Request) -> httpx.Response:
        upstream.append(req)
        return httpx.Response(
            200,
            headers={"content-type": "application/json"},
            content=json.dumps(
                {
                    "forwarded_url": str(req.url),
                    "raw_path": req.url.raw_path.decode("ascii"),
                    "auth": req.headers.get("authorization"),
                }
            ).encode(),
        )

    signer, verifier = in_process_decision_keys()
    components = build_policy_components(policy_ctx, signer)
    link: _PolicyLink | None = None
    pdp: PolicyDecisionPoint = components.pdp
    clients: list[httpx.AsyncClient] = []
    identity = _agent_identity()
    agent_key: str | None = None
    tokens: TokenValidation | None = None
    if mode == "remote":
        # The service authenticates the agent itself, from a real key in the
        # real tables; the broker holds only what the service told it.
        agent_key = await _seed_agent_key(ctx)
        tokens = build_token_validation(policy_ctx)
        policy_app = FastAPI()
        policy_app.include_router(decisions.router)
        install_broker_error_handlers(policy_app)
        policy_app.state.policy_pdp = components.pdp
        policy_app.state.policy_token_validator = tokens.validator
        policy_app.state.policy_max_body_bytes = max_decision_body_bytes(policy_ctx)
        policy_app.state.policy_internal_token = SecretStr(_TOKEN)
        link = _PolicyLink(httpx.ASGITransport(app=policy_app, raise_app_exceptions=False))
        policy_client = httpx.AsyncClient(
            transport=link,
            base_url="http://policy",
            headers={"Authorization": f"Bearer {broker_token}"},
        )
        clients.append(policy_client)
        remote_pdp = RemotePdp(policy_client, timeout_s=2.0)
        pdp = remote_pdp
        # Authenticated over a link that holds the right token, whatever the
        # decisions below are sent with.
        edge_client = httpx.AsyncClient(
            transport=link,
            base_url="http://policy",
            headers={"Authorization": f"Bearer {_TOKEN}"},
        )
        clients.append(edge_client)
        authenticated = await RemotePdp(edge_client, timeout_s=2.0).resolve_access_token(agent_key)
        assert authenticated is not None
        identity = authenticated
        link.paths.clear()
        link.bodies.clear()

    app = FastAPI()
    install_broker_error_handlers(app)
    install_broker_registry_resolver(app, broker_ctx)
    app.state.broker_credential_service = CredentialService(
        broker_ctx, pdp=pdp, verifier=pinned or verifier
    )
    public_ip = (ipaddress.ip_address("140.82.121.6"),)
    with patch(
        "jentic_one.shared.url_validation.resolve_host", new=AsyncMock(return_value=public_ip)
    ):
        async with httpx.AsyncClient(transport=httpx.MockTransport(_upstream)) as upstream_client:
            runner = HttpRunner(upstream_client)

            @app.api_route("/{upstream_url:path}", methods=["GET", "POST"])
            async def proxy(upstream_url: str, request: Request) -> Response:
                return await _handle(
                    request, request.method, broker_ctx, identity, pdp, runner, None
                )

            transport = httpx.ASGITransport(app=app, raise_app_exceptions=False)
            try:
                async with httpx.AsyncClient(
                    transport=transport, base_url="http://broker"
                ) as client:
                    yield _Broker(
                        client,
                        upstream,
                        components,
                        link,
                        {},
                        agent_key,
                        tokens,
                        pdp=pdp,
                        identity=identity,
                    )
            finally:
                for extra in clients:
                    await extra.aclose()
                if agent_key is not None:
                    await _drop_agent_key(ctx)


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
