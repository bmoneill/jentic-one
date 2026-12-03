"""The remote policy decision point: the wire protocol, the client and the fail-closed rule.

A ``policy`` app serving the decision routes is mounted behind ``RemotePdp``
over an ASGI transport, with a scripted PDP behind it, so each test sees the
exact bytes a broker and a policy service would exchange. The PDP's own logic
(bindings, rules, use spend) is covered where it runs against real databases.
"""

from __future__ import annotations

from collections.abc import AsyncIterator, Mapping
from contextlib import asynccontextmanager
from typing import Any

import httpx
import pytest
from fastapi import FastAPI
from pydantic import SecretStr

from jentic_one.broker.adapters.remote_pdp import RemotePdp
from jentic_one.broker.core.delivery_decision import (
    DecisionSigner,
    DecisionVerifier,
    RequestDigest,
    in_process_decision_keys,
    nonce_binding,
)
from jentic_one.broker.core.directives import AgentDirective
from jentic_one.broker.core.errors import (
    ActionDeniedError,
    CredentialBindingExpiredError,
    CredentialNotProvisionedError,
    PolicyUnavailableError,
)
from jentic_one.broker.services.policy.authorization import ExecutionAuthorization
from jentic_one.broker.services.policy.handle import CredentialHandle
from jentic_one.broker.services.policy.pdp import (
    DeliveryDecision,
    DeliveryRequest,
    RenewalHold,
)
from jentic_one.broker.services.policy.wire import WireError
from jentic_one.broker.web.errors import install_broker_error_handlers
from jentic_one.policy.web.routers import decisions
from jentic_one.shared.auth.identity import Identity
from jentic_one.shared.broker.protocols import RuleVerdict
from jentic_one.shared.config import PolicyConfig
from jentic_one.shared.deadline import bind_request_deadline, remaining_budget
from jentic_one.shared.models import ActorType
from jentic_one.shared.models.credentials import CredentialType, StoredCredentialType
from jentic_one.shared.schemas import APIReference

_TOKEN = "internal-token"  # pragma: allowlist secret
_API = APIReference(vendor="api.example.com", name="payments", version="1")
_AGENT = Identity(
    sub="agnt_remote",
    actor_type=ActorType.AGENT,
    permissions=["broker:execute"],
    auth_token_sha256="ab" * 32,
)
_HANDLE = CredentialHandle(
    credential_id="cred_remote",
    name="payments-key",
    created_by="usr_owner",
    wire_type=CredentialType.API_KEY,
    stored_type=StoredCredentialType.API_KEY,
    provider="api.example.com",
    server_variables={"region": "eu"},
)


class _ScriptedPdp:
    """A PDP whose answers each test sets; records what it was asked and its deadline."""

    def __init__(self, signer: DecisionSigner) -> None:
        self.signer = signer
        self.execution: ExecutionAuthorization | Exception = ExecutionAuthorization(
            allowed_credential_ids=["cred_remote"], selected_credential=_HANDLE
        )
        self.delivery: DeliveryDecision | RenewalHold | Exception | None = None
        self.asked: list[Any] = []
        self.budgets: list[float | None] = []

    async def authorize_execution(self, **kwargs: Any) -> ExecutionAuthorization:
        self.asked.append(kwargs)
        self.budgets.append(remaining_budget())
        if isinstance(self.execution, Exception):
            raise self.execution
        return self.execution

    async def authorize_delivery(self, request: DeliveryRequest) -> DeliveryDecision | RenewalHold:
        self.asked.append(request)
        self.budgets.append(remaining_budget())
        if isinstance(self.delivery, Exception):
            raise self.delivery
        if self.delivery is not None:
            return self.delivery
        token, jti = self.signer.sign(
            binding=request.binding,
            agent_id=request.identity.sub,
            api=request.api,
            credential_id=request.credential_id,
            use_key=request.use_key,
            trace_id=request.trace_id,
            agent_token_sha256=request.identity.auth_token_sha256,
            request=request.request,
        )
        return DeliveryDecision(
            token=token,
            jti=jti,
            agent_id=request.identity.sub,
            credential_id=request.credential_id,
            api=request.api,
            use_key=request.use_key,
            trace_id=request.trace_id,
        )


def _policy_app(pdp: _ScriptedPdp, *, token: str | None = _TOKEN) -> FastAPI:
    app = FastAPI()
    app.include_router(decisions.router)
    install_broker_error_handlers(app)
    app.state.policy_pdp = pdp
    app.state.policy_internal_token = None if token is None else SecretStr(token)
    return app


@asynccontextmanager
async def _remote(
    pdp: _ScriptedPdp,
    *,
    broker_token: str = _TOKEN,
    transport: httpx.AsyncBaseTransport | None = None,
    timeout_s: float = 2.0,
) -> AsyncIterator[RemotePdp]:
    client = httpx.AsyncClient(
        transport=transport or httpx.ASGITransport(app=_policy_app(pdp)),
        base_url="http://policy",
        headers={"Authorization": f"Bearer {broker_token}"},
    )
    try:
        yield RemotePdp(client, timeout_s=timeout_s)
    finally:
        await client.aclose()


@pytest.fixture()
def keys() -> tuple[DecisionSigner, DecisionVerifier]:
    return in_process_decision_keys()


def _execute_kwargs(**overrides: Any) -> dict[str, Any]:
    kwargs: dict[str, Any] = {
        "identity": _AGENT,
        "api": _API,
        "operation_id": "op_charge",
        "method": "POST",
        "path": "/v1/charges",
        "instance": "/api.example.com/v1/charges",
        "request_server_variables": {"region": "eu"},
        "upstream_url": "https://api.example.com/v1/charges",
        "trace_id": "a" * 32,
    }
    kwargs.update(overrides)
    return kwargs


def _delivery_request(**overrides: Any) -> DeliveryRequest:
    fields: dict[str, Any] = {
        "identity": _AGENT,
        "api": _API,
        "credential_id": "cred_remote",
        "binding": nonce_binding(b"n" * 32),
        "allowed_credential_ids": ["cred_remote"],
        "use_key": "job_1",
        "trace_id": "a" * 32,
        "request": RequestDigest.of(
            method="POST", url="https://api.example.com/v1/charges", body=b'{"a": 1}'
        ),
    }
    fields.update(overrides)
    return DeliveryRequest(**fields)


async def test_an_authorization_crosses_the_wire_whole(
    keys: tuple[DecisionSigner, DecisionVerifier],
) -> None:
    pdp = _ScriptedPdp(keys[0])
    pdp.execution = ExecutionAuthorization(
        allowed_credential_ids=["cred_remote", "cred_other"],
        selected_credential=_HANDLE,
        verdict=RuleVerdict.REQUIRE_APPROVAL,
        matched_rule_id="apr_1",
    )
    async with _remote(pdp) as remote:
        got = await remote.authorize_execution(**_execute_kwargs(credential_name="payments-key"))

    assert got == pdp.execution
    asked = pdp.asked[0]
    assert asked["identity"] == _AGENT
    assert asked["credential_name"] == "payments-key"
    assert asked["request_server_variables"] == {"region": "eu"}
    assert asked["upstream_url"] == "https://api.example.com/v1/charges"


async def test_a_denial_arrives_as_the_error_the_pdp_raised() -> None:
    directive = AgentDirective(
        strategy="prompt_human",
        parameters={"x": 1},
        human_readable_instruction="Ask the owner to change the rule.",
    )
    pdp = _ScriptedPdp(in_process_decision_keys()[0])
    pdp.execution = ActionDeniedError(
        "Denied by rule",
        type="action_denied",
        extra={"rule": "r1", "nested": {"a": [1, 2]}},
        directive=directive,
        headers={"X-Why": "rule"},
        instance="/api.example.com/v1/charges",
    )
    async with _remote(pdp) as remote:
        with pytest.raises(ActionDeniedError) as raised:
            await remote.authorize_execution(**_execute_kwargs())

    error = raised.value
    assert (error.detail, error.type) == ("Denied by rule", "action_denied")
    assert error.extra == {"rule": "r1", "nested": {"a": [1, 2]}}
    assert error.directive == directive
    assert error.headers == {"X-Why": "rule"}
    assert error.instance == "/api.example.com/v1/charges"


async def test_an_ended_binding_keeps_what_the_route_needs_to_hold_the_call() -> None:
    error = CredentialBindingExpiredError("The binding has expired")
    error.ended_credential_id = "cred_remote"
    error.holds_for_renewal = False
    pdp = _ScriptedPdp(in_process_decision_keys()[0])
    pdp.execution = error
    async with _remote(pdp) as remote:
        with pytest.raises(CredentialBindingExpiredError) as raised:
            await remote.authorize_execution(**_execute_kwargs())

    assert raised.value.ended_credential_id == "cred_remote"
    assert raised.value.holds_for_renewal is False
    assert raised.value.type == "credential_binding_expired"


async def test_a_delivery_decision_verifies_against_the_pinned_key(
    keys: tuple[DecisionSigner, DecisionVerifier],
) -> None:
    signer, verifier = keys
    request = _delivery_request()
    async with _remote(_ScriptedPdp(signer)) as remote:
        decision = await remote.authorize_delivery(request)

    assert isinstance(decision, DeliveryDecision)
    claims = verifier.verify(
        decision.token,
        binding=request.binding,
        agent_id=_AGENT.sub,
        api=_API,
        credential_id="cred_remote",
        use_key="job_1",
        agent_token_sha256=_AGENT.auth_token_sha256,
        request=request.request,
    )
    assert claims.jti == decision.jti


async def test_a_renewal_hold_arrives_as_an_outcome_not_an_error() -> None:
    pdp = _ScriptedPdp(in_process_decision_keys()[0])
    pdp.delivery = RenewalHold(api=_API, credential_id="cred_remote", holds=True)
    async with _remote(pdp) as remote:
        outcome = await remote.authorize_delivery(_delivery_request())

    assert outcome == RenewalHold(api=_API, credential_id="cred_remote", holds=True)


async def test_a_delivery_refusal_is_raised_like_the_in_process_one() -> None:
    pdp = _ScriptedPdp(in_process_decision_keys()[0])
    pdp.delivery = CredentialNotProvisionedError("Nothing is provisioned")
    async with _remote(pdp) as remote:
        with pytest.raises(CredentialNotProvisionedError):
            await remote.authorize_delivery(_delivery_request())


async def test_the_callers_remaining_budget_bounds_the_decision() -> None:
    pdp = _ScriptedPdp(in_process_decision_keys()[0])
    async with _remote(pdp) as remote:
        with bind_request_deadline(8.0):
            await remote.authorize_execution(**_execute_kwargs())
        await remote.authorize_execution(**_execute_kwargs())

    bound, unbound = pdp.budgets
    assert bound is not None and 0 < bound <= 8.0
    assert unbound is None


async def test_a_wrong_internal_token_decides_nothing() -> None:
    pdp = _ScriptedPdp(in_process_decision_keys()[0])
    async with _remote(pdp, broker_token="not-the-token") as remote:  # pragma: allowlist secret
        with pytest.raises(PolicyUnavailableError) as raised:
            await remote.authorize_execution(**_execute_kwargs())

    assert raised.value.extra == {"reason": "status_401"}
    assert pdp.asked == []


async def test_a_service_with_no_token_configured_refuses_everyone() -> None:
    pdp = _ScriptedPdp(in_process_decision_keys()[0])
    client = httpx.AsyncClient(
        transport=httpx.ASGITransport(app=_policy_app(pdp, token=None)),
        base_url="http://policy",
        headers={"Authorization": "Bearer "},
    )
    async with client:
        with pytest.raises(PolicyUnavailableError):
            await RemotePdp(client, timeout_s=2).authorize_execution(**_execute_kwargs())

    assert pdp.asked == []


def _transport(handler: Any) -> httpx.MockTransport:
    return httpx.MockTransport(handler)


@pytest.mark.parametrize(
    ("handler", "reason"),
    [
        pytest.param(
            lambda request: (_ for _ in ()).throw(httpx.ConnectError("refused")),
            "unreachable",
            id="unreachable",
        ),
        pytest.param(
            lambda request: (_ for _ in ()).throw(httpx.ReadTimeout("slow")),
            "timeout",
            id="timeout",
        ),
        pytest.param(lambda request: httpx.Response(500, text="boom"), "status_500", id="500"),
        pytest.param(lambda request: httpx.Response(307), "status_307", id="redirect"),
        pytest.param(
            lambda request: httpx.Response(200, text="not json"), "malformed_outcome", id="garbage"
        ),
        pytest.param(
            lambda request: httpx.Response(200, json={"outcome": "authorized"}),
            "malformed_outcome",
            id="outcome-without-authorization",
        ),
    ],
)
async def test_any_failure_to_decide_refuses_the_call(handler: Any, reason: str) -> None:
    pdp = _ScriptedPdp(in_process_decision_keys()[0])
    async with _remote(pdp, transport=_transport(handler)) as remote:
        with pytest.raises(PolicyUnavailableError) as raised:
            await remote.authorize_execution(**_execute_kwargs())
        with pytest.raises(PolicyUnavailableError):
            await remote.authorize_delivery(_delivery_request())

    assert raised.value.extra["reason"] == reason
    assert raised.value.headers == {"Retry-After": "1"}
    assert raised.value.pre_send is True


async def test_a_denial_this_version_cannot_name_is_no_decision() -> None:
    body = {
        "outcome": "denied",
        "error": WireError(
            error_class="ErrorFromTheFuture", detail="?", type="future_type"
        ).model_dump(mode="json"),
    }
    async with _remote(
        _ScriptedPdp(in_process_decision_keys()[0]),
        transport=_transport(lambda request: httpx.Response(200, json=body)),
    ) as remote:
        with pytest.raises(PolicyUnavailableError) as raised:
            await remote.authorize_execution(**_execute_kwargs())

    assert raised.value.extra == {"reason": "unknown_error_class"}


async def test_no_time_left_asks_nobody() -> None:
    calls: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(request)
        return httpx.Response(500)

    pdp = _ScriptedPdp(in_process_decision_keys()[0])
    async with _remote(pdp, transport=_transport(handler)) as remote:
        with (
            bind_request_deadline(0.000001),
            pytest.raises(PolicyUnavailableError) as raised,
        ):
            await remote.authorize_execution(**_execute_kwargs())

    assert raised.value.extra == {"reason": "deadline"}
    assert calls == []


def test_the_client_presents_the_internal_token_and_never_follows_redirects() -> None:
    config = PolicyConfig(
        mode="remote", url="http://policy:8080", internal_token=SecretStr(_TOKEN), timeout_s=1.5
    )
    remote = RemotePdp.from_config(config)
    client: Mapping[str, Any] = {
        "auth": remote._client.headers["authorization"],
        "redirects": remote._client.follow_redirects,
        "base": str(remote._client.base_url),
    }
    assert client == {
        "auth": f"Bearer {_TOKEN}",
        "redirects": False,
        "base": "http://policy:8080",
    }
