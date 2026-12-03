"""The broker route end to end, with the policy decision made in-process and by a remote service.

The same scenarios run in both modes against real databases: an allowed call is
injected and forwarded, a rule denial renders the same problem, and a hold
or a refusal never reaches the upstream. Remote mode adds what the transport
makes possible: a policy service that is down, mis-keyed or answering with a
decision the broker does not pin refuses the call (503) with nothing sent
upstream and no credential material read.
"""

from __future__ import annotations

import ipaddress
import json
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from typing import Any
from unittest.mock import AsyncMock, patch

import httpx
import pytest
from fastapi import FastAPI, Request, Response
from pydantic import SecretStr

from jentic_one.broker.adapters.remote_pdp import RemotePdp
from jentic_one.broker.adapters.runners.http import HttpRunner
from jentic_one.broker.core.delivery_decision import (
    DecisionVerifier,
    in_process_decision_keys,
)
from jentic_one.broker.core.setup import PolicyComponents, build_policy_components
from jentic_one.broker.services.credentials.orchestrator import CredentialService
from jentic_one.broker.services.policy.pdp import PolicyDecisionPoint
from jentic_one.broker.web.errors import install_broker_error_handlers
from jentic_one.broker.web.routers.execute import _handle
from jentic_one.policy.web.routers import decisions
from jentic_one.shared.context import Context
from jentic_one.wiring import install_broker_registry_resolver
from tests.integration.broker.test_nested_path_execution import (
    _HOST,
    _PAT_SECRET,
    _agent_identity,
    _set_rules,
    seeded_env,  # noqa: F401  (fixture)
)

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
        self.cut = False

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        self.paths.append(request.url.path)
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


@pytest.fixture(params=["in_process", "remote"])
def mode(request: pytest.FixtureRequest) -> str:
    return str(request.param)


@asynccontextmanager
async def _broker(
    ctx: Context,
    mode: str,
    *,
    broker_token: str = _TOKEN,
    pinned: DecisionVerifier | None = None,
) -> AsyncIterator[_Broker]:
    """The route with a PDP behind it; ``pinned`` overrides the keys the broker trusts."""
    upstream: list[httpx.Request] = []

    def _upstream(req: httpx.Request) -> httpx.Response:
        upstream.append(req)
        return httpx.Response(
            200,
            headers={"content-type": "application/json"},
            content=json.dumps({"auth": req.headers.get("authorization")}).encode(),
        )

    signer, verifier = in_process_decision_keys()
    components = build_policy_components(ctx, signer)
    link: _PolicyLink | None = None
    pdp: PolicyDecisionPoint = components.pdp
    clients: list[httpx.AsyncClient] = []
    if mode == "remote":
        policy_app = FastAPI()
        policy_app.include_router(decisions.router)
        install_broker_error_handlers(policy_app)
        policy_app.state.policy_pdp = components.pdp
        policy_app.state.policy_internal_token = SecretStr(_TOKEN)
        link = _PolicyLink(httpx.ASGITransport(app=policy_app, raise_app_exceptions=False))
        policy_client = httpx.AsyncClient(
            transport=link,
            base_url="http://policy",
            headers={"Authorization": f"Bearer {broker_token}"},
        )
        clients.append(policy_client)
        pdp = RemotePdp(policy_client, timeout_s=2.0)

    app = FastAPI()
    install_broker_error_handlers(app)
    install_broker_registry_resolver(app, ctx)
    app.state.broker_credential_service = CredentialService(
        ctx, pdp=pdp, verifier=pinned or verifier
    )
    identity = _agent_identity()
    public_ip = (ipaddress.ip_address("140.82.121.6"),)
    with patch(
        "jentic_one.shared.url_validation.resolve_host", new=AsyncMock(return_value=public_ip)
    ):
        async with httpx.AsyncClient(transport=httpx.MockTransport(_upstream)) as upstream_client:
            runner = HttpRunner(upstream_client)

            @app.api_route("/{upstream_url:path}", methods=["GET", "POST"])
            async def proxy(upstream_url: str, request: Request) -> Response:
                return await _handle(request, request.method, ctx, identity, pdp, runner, None)

            transport = httpx.ASGITransport(app=app, raise_app_exceptions=False)
            try:
                async with httpx.AsyncClient(
                    transport=transport, base_url="http://broker"
                ) as client:
                    yield _Broker(client, upstream, components, link)
            finally:
                for extra in clients:
                    await extra.aclose()


async def test_an_allowed_call_is_injected_and_forwarded(
    seeded_env: dict[str, Any],  # noqa: F811
    mode: str,
) -> None:
    ctx: Context = seeded_env["ctx"]
    async with _broker(ctx, mode) as broker:
        await _set_rules(ctx, broker.components.rule_evaluator, _ALLOW_READ)

        response = await broker.client.get(_PATH)

    assert response.status_code == 200, response.text
    assert response.json() == {"auth": f"Bearer {_PAT_SECRET}"}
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
