"""The broker route behind a policy decision point in either mode, for route-level tests.

``broker_in_mode`` mounts the real execute handler with an upstream stub, and puts
the policy decision either in-process or behind the ``policy`` service's wire (an
in-process ASGI app over the same databases), so a scenario can run unchanged in
both. In remote mode the agent is authenticated by the service from a real key in
the real tables, as in a deployment, and ``link`` records what crossed the wire.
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
from fastapi import FastAPI, Request, Response
from pydantic import SecretStr
from sqlalchemy import text

from jentic_one.broker.adapters.remote_pdp import RemotePdp
from jentic_one.broker.adapters.runners.http import HttpRunner
from jentic_one.broker.core.delivery_decision import DecisionVerifier, in_process_decision_keys
from jentic_one.broker.core.setup import (
    PolicyComponents,
    TokenValidation,
    build_policy_components,
    build_token_validation,
)
from jentic_one.broker.services.credentials.orchestrator import CredentialService
from jentic_one.broker.services.policy.pdp import PolicyDecisionPoint
from jentic_one.broker.web.errors import install_broker_error_handlers
from jentic_one.broker.web.routers.execute import _handle
from jentic_one.policy.web.app import max_decision_body_bytes
from jentic_one.policy.web.routers import decisions
from jentic_one.shared.auth.api_key_resolver import AGENT_API_KEY_PREFIX
from jentic_one.shared.auth.identity import Identity
from jentic_one.shared.context import Context
from jentic_one.wiring import install_broker_registry_resolver
from tests.integration.roles import as_role

INTERNAL_TOKEN = "internal-token"  # pragma: allowlist secret


class PolicyLink(httpx.AsyncBaseTransport):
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
class BrokerUnderTest:
    client: httpx.AsyncClient
    upstream: list[httpx.Request]
    components: PolicyComponents
    link: PolicyLink | None = None
    notes: dict[str, Any] = field(default_factory=dict)
    #: Remote mode only: the agent's key, and the service's token caches.
    agent_key: str | None = None
    tokens: TokenValidation | None = None
    #: What the route asks for decisions, and who it asks as.
    pdp: PolicyDecisionPoint | None = None
    identity: Identity | None = None


async def seed_agent_key(ctx: Context, agent_id: str) -> str:
    raw_key = f"{AGENT_API_KEY_PREFIX}{secrets.token_hex(16)}"
    await drop_agent_key(ctx, agent_id)
    async with ctx.admin_db.session() as session:
        await session.execute(
            text(
                "INSERT INTO agent_credentials (id, agent_id, api_key_hash, created_by) "
                "VALUES (:id, :agent_id, :hash, 'system:test')"
            ),
            {
                "id": f"agc_{agent_id}",
                "agent_id": agent_id,
                "hash": hashlib.sha256(raw_key.encode()).hexdigest(),
            },
        )
        await session.commit()
    return raw_key


async def drop_agent_key(ctx: Context, agent_id: str) -> None:
    async with ctx.admin_db.session() as session:
        await session.execute(
            text("DELETE FROM agent_credentials WHERE agent_id = :id"), {"id": agent_id}
        )
        await session.commit()


@asynccontextmanager
async def broker_in_mode(
    ctx: Context,
    mode: str,
    agent: Identity,
    *,
    broker_token: str = INTERNAL_TOKEN,
    pinned: DecisionVerifier | None = None,
    roles: bool = False,
) -> AsyncIterator[BrokerUnderTest]:
    """The route with a PDP behind it, for ``agent``.

    ``pinned`` overrides the keys the broker trusts.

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
        async with _broker_with(
            ctx, policy_ctx, broker_ctx, mode, agent, broker_token, pinned
        ) as broker:
            yield broker


@asynccontextmanager
async def _broker_with(
    ctx: Context,
    policy_ctx: Context,
    broker_ctx: Context,
    mode: str,
    agent: Identity,
    broker_token: str,
    pinned: DecisionVerifier | None,
) -> AsyncIterator[BrokerUnderTest]:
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
    link: PolicyLink | None = None
    pdp: PolicyDecisionPoint = components.pdp
    clients: list[httpx.AsyncClient] = []
    identity = agent
    agent_key: str | None = None
    tokens: TokenValidation | None = None
    if mode == "remote":
        # The service authenticates the agent itself, from a real key in the
        # real tables; the broker holds only what the service told it.
        agent_key = await seed_agent_key(ctx, agent.sub)
        tokens = build_token_validation(policy_ctx)
        policy_app = FastAPI()
        policy_app.include_router(decisions.router)
        install_broker_error_handlers(policy_app)
        policy_app.state.policy_pdp = components.pdp
        policy_app.state.policy_token_validator = tokens.validator
        policy_app.state.policy_max_body_bytes = max_decision_body_bytes(policy_ctx)
        policy_app.state.policy_internal_token = SecretStr(INTERNAL_TOKEN)
        link = PolicyLink(httpx.ASGITransport(app=policy_app, raise_app_exceptions=False))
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
            headers={"Authorization": f"Bearer {INTERNAL_TOKEN}"},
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
                    yield BrokerUnderTest(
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
                    await drop_agent_key(ctx, agent.sub)
