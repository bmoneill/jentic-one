"""The remote policy decision point: the wire protocol, the client and the fail-closed rule.

A ``policy`` app serving the decision routes is mounted behind ``RemotePdp``
over an ASGI transport, with a scripted PDP behind it, so each test sees the
exact bytes a broker and a policy service would exchange. The PDP's own logic
(bindings, rules, use spend) is covered where it runs against real databases.
"""

from __future__ import annotations

from collections.abc import AsyncIterator, Mapping
from contextlib import asynccontextmanager
from datetime import UTC, datetime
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
    AgentAuthenticationFailedError,
    ApprovalPendingLimitError,
    CredentialBindingExpiredError,
    CredentialNotProvisionedError,
    PolicyUnavailableError,
)
from jentic_one.broker.services.policy.authorization import ExecutionAuthorization
from jentic_one.broker.services.policy.handle import CredentialHandle
from jentic_one.broker.services.policy.holds import FiledHold, HoldFiling, HoldRequest
from jentic_one.broker.services.policy.pdp import (
    DeliveryDecision,
    DeliveryRequest,
    RenewalHold,
)
from jentic_one.broker.services.policy.wire import HoldRequestBody, WireError
from jentic_one.broker.web.errors import install_broker_error_handlers
from jentic_one.policy.web.routers import decisions
from jentic_one.shared.auth.errors import TokenValidationError
from jentic_one.shared.auth.identity import Identity
from jentic_one.shared.broker.protocols import RuleVerdict
from jentic_one.shared.config import PolicyConfig
from jentic_one.shared.deadline import bind_request_deadline, remaining_budget
from jentic_one.shared.jobs.hold import HoldOutcome
from jentic_one.shared.jobs.protocols import (
    ActorAuthority,
    QueuedExecutionRequest,
    QueuedExecutionVerdict,
)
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
_BEARER = "agent-bearer"  # pragma: allowlist secret
# What the broker holds after the service authenticated the agent's bearer.
_PRESENTED = _AGENT.model_copy(update={"presented_credential": SecretStr(_BEARER)})
_HANDLE = CredentialHandle(
    credential_id="cred_remote",
    name="payments-key",
    created_by="usr_owner",
    wire_type=CredentialType.API_KEY,
    stored_type=StoredCredentialType.API_KEY,
    provider="api.example.com",
    server_variables={"region": "eu"},
)


class _ScriptedValidator:
    """The service's token validator: it knows one agent bearer."""

    async def validate(self, token: str) -> Identity:
        if token != _BEARER:
            raise TokenValidationError("unknown_token")
        return _AGENT


class _ScriptedJobs:
    """The running jobs the service knows: ``job_1`` was enqueued by the agent."""

    async def actor(self, job_id: str) -> tuple[str, str] | None:
        return (_AGENT.sub, "agent") if job_id == "job_1" else None


class _ScriptedQueued:
    """The service's queued re-authorization and actor read: scripted answers, recorded asks."""

    def __init__(self) -> None:
        self.asked: list[QueuedExecutionRequest] = []
        self.verdict = QueuedExecutionVerdict(
            allowed=True, allowed_credential_ids=("cred_remote",), credential_id="cred_remote"
        )
        self.authority_asked: list[dict[str, Any]] = []
        self.live = ActorAuthority(active=True, holds_permission=True)

    async def authorize(self, request: QueuedExecutionRequest) -> QueuedExecutionVerdict:
        self.asked.append(request)
        return self.verdict

    async def authority(self, **kwargs: Any) -> ActorAuthority:
        self.authority_asked.append(kwargs)
        return self.live


class _ScriptedPdp:
    """A PDP whose answers each test sets; records what it was asked and its deadline."""

    def __init__(self, signer: DecisionSigner) -> None:
        self.signer = signer
        self.execution: ExecutionAuthorization | Exception = ExecutionAuthorization(
            allowed_credential_ids=["cred_remote"], selected_credential=_HANDLE
        )
        self.delivery: DeliveryDecision | RenewalHold | Exception | None = None
        self.hold: FiledHold | Exception | None = None
        self.asked: list[Any] = []
        self.budgets: list[float | None] = []

    async def authorize_execution(self, **kwargs: Any) -> ExecutionAuthorization:
        self.asked.append(kwargs)
        self.budgets.append(remaining_budget())
        if isinstance(self.execution, Exception):
            raise self.execution
        return self.execution

    async def file_hold(self, filing: HoldFiling) -> FiledHold:
        self.asked.append(filing)
        self.budgets.append(remaining_budget())
        if isinstance(self.hold, Exception):
            raise self.hold
        assert self.hold is not None
        return self.hold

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


def _policy_app(
    pdp: _ScriptedPdp, *, token: str | None = _TOKEN, max_body: int = 1024 * 1024
) -> FastAPI:
    app = FastAPI()
    app.include_router(decisions.router)
    install_broker_error_handlers(app)
    app.state.policy_pdp = pdp
    app.state.policy_token_validator = _ScriptedValidator()
    app.state.policy_running_jobs = _ScriptedJobs()
    queued = _ScriptedQueued()
    app.state.policy_queued_authorizer = queued
    app.state.policy_actor_status = queued
    app.state.policy_queued = queued
    app.state.policy_max_body_bytes = max_body
    app.state.policy_internal_token = None if token is None else SecretStr(token)
    return app


@asynccontextmanager
async def _remote(
    pdp: _ScriptedPdp,
    *,
    broker_token: str = _TOKEN,
    transport: httpx.AsyncBaseTransport | None = None,
    timeout_s: float = 2.0,
    max_body: int = 1024 * 1024,
) -> AsyncIterator[RemotePdp]:
    client = httpx.AsyncClient(
        transport=transport or httpx.ASGITransport(app=_policy_app(pdp, max_body=max_body)),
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
        "identity": _PRESENTED,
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


async def test_the_service_decides_for_the_identity_it_derives_from_the_bearer(
    keys: tuple[DecisionSigner, DecisionVerifier],
) -> None:
    """A broker that claims another identity does not change who the decision is for."""
    pdp = _ScriptedPdp(keys[0])
    forged = Identity(
        sub="agnt_forged",
        actor_type=ActorType.AGENT,
        permissions=["broker:execute", "admin:everything"],
        presented_credential=SecretStr(_BEARER),
    )
    async with _remote(pdp) as remote:
        await remote.authorize_execution(**_execute_kwargs(identity=forged))
        await remote.authorize_delivery(_delivery_request(identity=forged, use_key=None))

    assert [
        asked["identity"].sub if isinstance(asked, dict) else asked.identity.sub
        for asked in pdp.asked
    ] == [
        _AGENT.sub,
        _AGENT.sub,
    ]


async def test_a_bearer_the_service_does_not_accept_is_refused_before_any_decision(
    keys: tuple[DecisionSigner, DecisionVerifier],
) -> None:
    """The token was revoked after the broker accepted it: the call is a 401, not a 503."""
    pdp = _ScriptedPdp(keys[0])
    revoked = _AGENT.model_copy(update={"presented_credential": SecretStr("revoked-bearer")})
    async with _remote(pdp) as remote:
        with pytest.raises(AgentAuthenticationFailedError):
            await remote.authorize_execution(**_execute_kwargs(identity=revoked))
        with pytest.raises(AgentAuthenticationFailedError):
            await remote.authorize_delivery(_delivery_request(identity=revoked, use_key=None))

    assert pdp.asked == []


async def test_an_execution_with_no_bearer_is_refused(
    keys: tuple[DecisionSigner, DecisionVerifier],
) -> None:
    pdp = _ScriptedPdp(keys[0])
    async with _remote(pdp) as remote:
        with pytest.raises(AgentAuthenticationFailedError):
            await remote.authorize_execution(**_execute_kwargs(identity=_AGENT))

    assert pdp.asked == []


async def test_only_queued_delivery_may_go_without_a_bearer(
    keys: tuple[DecisionSigner, DecisionVerifier],
) -> None:
    pdp = _ScriptedPdp(keys[0])
    async with _remote(pdp) as remote:
        with pytest.raises(AgentAuthenticationFailedError):
            await remote.authorize_delivery(_delivery_request(use_key=None))
        queued = await remote.authorize_delivery(_delivery_request(use_key="job_1"))

    assert isinstance(queued, DeliveryDecision)
    assert len(pdp.asked) == 1


async def test_the_service_authenticates_a_bearer_and_keeps_it_on_the_identity(
    keys: tuple[DecisionSigner, DecisionVerifier],
) -> None:
    async with _remote(_ScriptedPdp(keys[0])) as remote:
        identity = await remote.resolve_access_token(_BEARER)
        assert await remote.resolve_access_token("not-a-token") is None

    assert identity is not None
    assert identity.sub == _AGENT.sub
    assert identity.auth_token_sha256 == _AGENT.auth_token_sha256
    assert identity.presented_credential is not None
    assert identity.presented_credential.get_secret_value() == _BEARER
    # It never leaves the process in a serialized identity.
    assert _BEARER not in identity.model_dump_json()
    assert _BEARER not in repr(identity)


_BODY = b'{"card": "4242-marker-body"}'
_COOKIE = "session=marker-cookie"
_SEALED = {"enc": "sealed-by-the-broker"}


def _hold_request(**overrides: Any) -> HoldRequest:
    fields: dict[str, Any] = {
        "identity": _PRESENTED,
        "credential_id": "cred_remote",
        "matched_rule_id": "rule_1",
        "api_vendor": "api.example.com",
        "api_name": "payments",
        "api_version": "1",
        "operation_id": "op_charge",
        "method": "POST",
        "upstream_url": "https://api.example.com/v1/charges?card=marker-query",
        "body": _BODY,
        "headers": {"x-marker": "marker-header", "content-type": "application/json"},
        "cookie": _COOKIE,
        "trace_id": "a" * 32,
        "execution_id": "exec_1",
        "payload": _SEALED,
        "instance": "/api.example.com/v1/charges",
    }
    fields.update(overrides)
    return HoldRequest(**fields)


def _filed(**overrides: Any) -> FiledHold:
    fields: dict[str, Any] = {
        "job_id": "job_1",
        "approval_id": "held_1",
        "expires_at": datetime(2030, 1, 1, tzinfo=UTC),
        "execution_id": "exec_1",
        "joined": False,
    }
    fields.update(overrides)
    return FiledHold(
        hold=HoldOutcome(**fields), review_url="https://jentic.example/app/agents/approvals/held_1"
    )


def test_a_hold_request_tells_the_service_nothing_of_the_requests_contents() -> None:
    filing = _hold_request().filing(review_base="http://broker/")
    sent = HoldRequestBody.of(filing, deadline_s=1.0, agent_credential=_BEARER).model_dump_json()

    for contents in ("4242-marker-body", "marker-header", "marker-cookie", "marker-query"):
        assert contents not in sent
    assert filing.path == "/v1/charges"
    assert filing.payload == _SEALED
    # What it does carry decides whether an identical call already has a hold.
    changed = _hold_request(body=b'{"card": "other"}').filing(review_base="http://broker/")
    assert changed.fingerprint != filing.fingerprint
    assert _hold_request().filing(review_base="http://elsewhere/").fingerprint == filing.fingerprint


@pytest.mark.parametrize("joined", [False, True])
async def test_a_filed_hold_crosses_the_wire_whole(
    keys: tuple[DecisionSigner, DecisionVerifier], joined: bool
) -> None:
    pdp = _ScriptedPdp(keys[0])
    pdp.hold = _filed(joined=joined, explained=joined)
    async with _remote(pdp) as remote:
        got = await remote.file_hold(_hold_request().filing(review_base="http://broker/"))

    assert got == pdp.hold
    [asked] = pdp.asked
    assert asked.identity.sub == _AGENT.sub
    assert asked.payload == _SEALED
    assert asked.review_base == "http://broker/"
    assert asked.ended is None


async def test_a_pending_cap_denial_arrives_as_the_error_the_service_raised(
    keys: tuple[DecisionSigner, DecisionVerifier],
) -> None:
    pdp = _ScriptedPdp(keys[0])
    pdp.hold = ApprovalPendingLimitError(
        "Agent 'agnt_remote' already has 3 executions pending approval (limit 3)",
        type="approval_pending_limit_reached",
        extra={"pending": 3, "limit": 3},
        instance="/api.example.com/v1/charges",
    )
    async with _remote(pdp) as remote:
        with pytest.raises(ApprovalPendingLimitError) as raised:
            await remote.file_hold(_hold_request().filing(review_base=""))

    assert raised.value.type == "approval_pending_limit_reached"
    assert raised.value.extra == {"pending": 3, "limit": 3}


async def test_a_renewal_hold_keeps_the_ended_binding_it_answers() -> None:
    ended = CredentialBindingExpiredError(
        "The credential binding for this API has expired: its uses have run out",
        extra={"expired_reason": "uses"},
    )
    ended.ended_credential_id = "cred_remote"
    ended.holds_for_renewal = True
    pdp = _ScriptedPdp(in_process_decision_keys()[0])
    pdp.hold = _filed()
    async with _remote(pdp) as remote:
        await remote.file_hold(_hold_request(ended=ended).filing(review_base=""))

    [asked] = pdp.asked
    assert isinstance(asked.ended, CredentialBindingExpiredError)
    assert asked.ended.ended_credential_id == "cred_remote"
    assert asked.ended.extra == {"expired_reason": "uses"}


async def test_a_hold_is_filed_for_the_agent_the_service_authenticates() -> None:
    pdp = _ScriptedPdp(in_process_decision_keys()[0])
    pdp.hold = _filed()
    forged = _PRESENTED.model_copy(update={"sub": "agnt_forged"})
    revoked = _AGENT.model_copy(update={"presented_credential": SecretStr("revoked-bearer")})
    async with _remote(pdp) as remote:
        await remote.file_hold(_hold_request(identity=forged).filing(review_base=""))
        for identity in (_AGENT, revoked):
            with pytest.raises(AgentAuthenticationFailedError):
                await remote.file_hold(_hold_request(identity=identity).filing(review_base=""))

    assert [asked.identity.sub for asked in pdp.asked] == [_AGENT.sub]


async def test_a_request_over_the_size_cap_is_refused_before_it_is_read() -> None:
    pdp = _ScriptedPdp(in_process_decision_keys()[0])
    pdp.hold = _filed()
    huge = {"enc": "x" * 4096}
    async with _remote(pdp, max_body=2048) as remote:
        with pytest.raises(PolicyUnavailableError) as raised:
            await remote.file_hold(_hold_request(payload=huge).filing(review_base=""))
        # A request within the cap is unaffected.
        await remote.file_hold(_hold_request().filing(review_base=""))

    assert raised.value.extra == {"reason": "status_413"}
    assert len(pdp.asked) == 1


def _queued_request(**overrides: Any) -> QueuedExecutionRequest:
    fields: dict[str, Any] = {
        "actor_id": _AGENT.sub,
        "actor_type": "agent",
        "method": "GET",
        "upstream_url": "https://api.example.com/v1/charges",
        "api_vendor": "api.example.com",
        "api_name": "payments",
        "api_version": "1",
        "credential_id": "cred_remote",
        "server_variables": {"region": "eu"},
        "job_id": "job_1",
        "auth_token_sha256": "ab" * 32,
        "auth_method": "jwt",
        "auth_expires_at": datetime(2030, 1, 1, tzinfo=UTC),
    }
    fields.update(overrides)
    return QueuedExecutionRequest(**fields)


@asynccontextmanager
async def _queued_remote(
    keys: tuple[DecisionSigner, DecisionVerifier],
) -> AsyncIterator[tuple[RemotePdp, _ScriptedQueued]]:
    app = _policy_app(_ScriptedPdp(keys[0]))
    client = httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app),
        base_url="http://policy",
        headers={"Authorization": f"Bearer {_TOKEN}"},
    )
    try:
        yield RemotePdp(client, timeout_s=2.0), app.state.policy_queued
    finally:
        await client.aclose()


async def test_a_queued_verdict_crosses_the_wire_whole(
    keys: tuple[DecisionSigner, DecisionVerifier],
) -> None:
    async with _queued_remote(keys) as (remote, queued):
        allowed = await remote.authorize(_queued_request())
        queued.verdict = QueuedExecutionVerdict(
            allowed=False, problem={"type": "action_denied", "status": 403, "detail": "no"}
        )
        denied = await remote.authorize(_queued_request())

    assert allowed == QueuedExecutionVerdict(
        allowed=True, allowed_credential_ids=("cred_remote",), credential_id="cred_remote"
    )
    assert denied.allowed is False
    assert denied.problem == {"type": "action_denied", "status": 403, "detail": "no"}
    # The request arrives as the worker built it.
    assert queued.asked[0] == _queued_request()


@pytest.mark.parametrize(
    "overrides",
    [
        {"job_id": None},
        {"job_id": "job_unknown"},
        {"actor_id": "agnt_someone_else"},
        {"actor_type": "user"},
        {"actor_type": "toolkit"},
    ],
)
async def test_a_queued_request_is_refused_unless_it_names_the_actors_running_job(
    keys: tuple[DecisionSigner, DecisionVerifier], overrides: dict[str, Any]
) -> None:
    async with _queued_remote(keys) as (remote, queued):
        verdict = await remote.authorize(_queued_request(**overrides))

    assert verdict.allowed is False
    assert verdict.problem is not None
    assert verdict.problem["status"] == 401
    assert queued.asked == []


async def test_an_actors_authority_crosses_the_wire(
    keys: tuple[DecisionSigner, DecisionVerifier],
) -> None:
    async with _queued_remote(keys) as (remote, queued):
        live = await remote.authority(
            actor_id=_AGENT.sub,
            actor_type="agent",
            permission="broker:execute",
            auth_token_sha256="ab" * 32,
            auth_method="jwt",
            session_generation=3,
        )
        queued.live = ActorAuthority(active=True, holds_permission=False)
        revoked = await remote.authority(
            actor_id=_AGENT.sub, actor_type="agent", permission="broker:execute"
        )

    assert live == ActorAuthority(active=True, holds_permission=True)
    assert revoked == ActorAuthority(active=True, holds_permission=False)
    assert queued.authority_asked[0] == {
        "actor_id": _AGENT.sub,
        "actor_type": "agent",
        "permission": "broker:execute",
        "auth_token_sha256": "ab" * 32,
        "auth_method": "jwt",
        "oauth_client_id": None,
        "oauth_grant_id": None,
        "session_generation": 3,
    }


async def test_a_queued_delivery_must_name_the_actor_of_a_running_job(
    keys: tuple[DecisionSigner, DecisionVerifier],
) -> None:
    pdp = _ScriptedPdp(keys[0])
    async with _remote(pdp) as remote:
        ok = await remote.authorize_delivery(_delivery_request(use_key="job_1"))
        for bad in (
            _delivery_request(use_key="job_unknown"),
            _delivery_request(
                use_key="job_1", identity=_AGENT.model_copy(update={"sub": "agnt_forged"})
            ),
            _delivery_request(
                use_key="job_1", identity=_AGENT.model_copy(update={"actor_type": ActorType.USER})
            ),
        ):
            with pytest.raises(AgentAuthenticationFailedError):
                await remote.authorize_delivery(bad)

    assert isinstance(ok, DeliveryDecision)
    assert len(pdp.asked) == 1
