"""Credential delivery asks the PDP before it reads any credential material.

``CredentialService.inject`` selects a credential (metadata only), asks the
policy decision point to release it, verifies the signed decision, and only
then loads that one row's material. These tests pin the order, what the PDP
is told, and that a decision which does not verify loads nothing. The
use-spend the in-process PDP performs runs against a real admin DB in
``tests/integration/test_grant_renewal_end_to_end.py``.
"""

from __future__ import annotations

import time
from datetime import UTC, datetime
from unittest.mock import AsyncMock, MagicMock

import jwt
import pytest

from jentic_one.broker.core.delivery_decision import (
    DecisionSigner,
    DecisionVerifier,
    RequestDigest,
    in_process_decision_keys,
)
from jentic_one.broker.core.errors import (
    CredentialBindingExpiredError,
    CredentialNotProvisionedError,
    DeliveryDecisionRejectedError,
)
from jentic_one.broker.services.credentials.orchestrator import CredentialService
from jentic_one.broker.services.policy import (
    DeliveryDecision,
    DeliveryRequest,
    InProcessPdp,
    PolicyDecisionPoint,
    RenewalHold,
)
from jentic_one.broker.services.policy.binding_use import uses_exhausted_denial
from jentic_one.broker.services.policy.handle import CredentialHandle
from jentic_one.shared.auth.identity import Identity
from jentic_one.shared.broker.protocols import (
    BoundCredential,
    ConnectableRegistration,
    CredentialDerivation,
    EndedBinding,
)
from jentic_one.shared.config import VendorRegistryConfig
from jentic_one.shared.deadline import bind_request_deadline
from jentic_one.shared.models import ActorType
from jentic_one.shared.models.credentials import CredentialType, StoredCredentialType
from jentic_one.shared.schemas import APIReference

_IDENTITY = Identity(
    sub="agent_42",
    actor_type=ActorType.AGENT,
    permissions=["execute"],
    expires_at=datetime(2999, 1, 1, tzinfo=UTC),
    active=True,
)
_API = APIReference(vendor="stripe", name="payments", version="v1")
_HANDLE = CredentialHandle(
    credential_id="cred_abc",
    name="abc",
    wire_type=CredentialType.API_KEY,
    stored_type=StoredCredentialType.API_KEY,
    provider="stripe",
)


@pytest.fixture(autouse=True)
def delivery_binding_check() -> None:
    """These tests run the PDP's real binding check (with a fake deriver), not the stub."""


class _RefusedError(Exception):
    """What the fake PDP raises to refuse a delivery."""


class _LoadedError(Exception):
    """Raised by the fake loader so a test can stop once material is reached."""


class _RecordingPdp:
    """Signs whatever it is asked, after letting a test rewrite the request."""

    def __init__(self, signer: DecisionSigner, *, refuse: bool = False) -> None:
        self.requests: list[DeliveryRequest] = []
        self.signer = signer
        self.refuse = refuse
        self.rewrite: dict[str, object] = {}

    async def authorize_delivery(self, request: DeliveryRequest) -> DeliveryDecision:
        self.requests.append(request)
        if self.refuse:
            raise _RefusedError
        signed: dict[str, object] = {
            "binding": request.binding,
            "agent_id": request.identity.sub,
            "api": request.api,
            "credential_id": request.credential_id,
            "use_key": request.use_key,
            "trace_id": request.trace_id,
            "agent_token_sha256": request.identity.auth_token_sha256,
            "request": request.request,
        }
        signed.update(self.rewrite)
        token, jti = self.signer.sign(**signed)  # type: ignore[arg-type]
        return DeliveryDecision(
            token=token,
            jti=jti,
            agent_id=request.identity.sub,
            credential_id=request.credential_id,
            api=request.api,
        )


class _Deriver:
    """The agent's bindings as the PDP derives them (the real queries run in integration)."""

    def __init__(self, *bound: str, ended: tuple[EndedBinding, ...] = ()) -> None:
        self.derivation = CredentialDerivation(
            credentials=tuple(BoundCredential(credential_id=c, rule_set_id=None) for c in bound),
            agent_bound_any=bool(bound) or bool(ended),
            api_served=True,
            identity_mismatch=None,
            ended_bindings=ended,
        )
        self.asked: list[tuple[str, str, str, str]] = []

    async def derive_credentials(
        self, *, agent_id: str, vendor: str, name: str, version: str
    ) -> CredentialDerivation:
        self.asked.append((agent_id, vendor, name, version))
        return self.derivation


def _pdp(signer: DecisionSigner, *bound: str, ended: tuple[EndedBinding, ...] = ()) -> InProcessPdp:
    return InProcessPdp(MagicMock(), signer, credential_deriver=_Deriver(*bound, ended=ended))


def _ctx() -> MagicMock:
    ctx = MagicMock()
    ctx.config.vendors = VendorRegistryConfig()
    return ctx


def _resolver(monkeypatch: pytest.MonkeyPatch) -> MagicMock:
    resolver = MagicMock(
        select=AsyncMock(return_value=_HANDLE),
        load=AsyncMock(side_effect=_LoadedError),
    )
    monkeypatch.setattr(
        "jentic_one.broker.services.credentials.orchestrator.CredentialResolver",
        lambda ctx: resolver,
    )
    return resolver


def _no_connect_guidance(monkeypatch: pytest.MonkeyPatch) -> None:
    """The 424 looks for an open connect session and a connect target; there are none."""
    for name in ("open_session_provisioning_url", "resolve_connect_target"):
        monkeypatch.setattr(
            f"jentic_one.broker.services.policy.failures.{name}", AsyncMock(return_value=None)
        )


def _spend(monkeypatch: pytest.MonkeyPatch) -> AsyncMock:
    spend = AsyncMock()
    monkeypatch.setattr(
        "jentic_one.broker.services.policy.pdp.BindingUseSpender",
        lambda ctx: MagicMock(spend=spend),
    )
    return spend


def _service(pdp: _RecordingPdp, verifier: DecisionVerifier) -> CredentialService:
    return CredentialService(
        _ctx(), connect_registrations=_NoRegistrations(), pdp=pdp, verifier=verifier
    )


def _recording(*, refuse: bool = False) -> tuple[_RecordingPdp, DecisionVerifier]:
    signer, verifier = in_process_decision_keys()
    return _RecordingPdp(signer, refuse=refuse), verifier


async def _inject(service: CredentialService, **kwargs: object) -> None:
    await service.inject(
        api_vendor="stripe",
        api_name="payments",
        api_version="v1",
        identity=_IDENTITY,
        **kwargs,  # type: ignore[arg-type]
    )


def test_the_in_process_pdp_is_a_policy_decision_point() -> None:
    signer, _ = in_process_decision_keys()
    assert isinstance(InProcessPdp(MagicMock(), signer), PolicyDecisionPoint)


def test_a_pdp_without_a_verifier_is_refused() -> None:
    pdp, _ = _recording()
    with pytest.raises(ValueError, match="DecisionVerifier"):
        CredentialService(_ctx(), pdp=pdp)


@pytest.mark.asyncio
async def test_a_refused_release_reads_no_material(monkeypatch: pytest.MonkeyPatch) -> None:
    resolver = _resolver(monkeypatch)
    pdp, verifier = _recording(refuse=True)

    with pytest.raises(_RefusedError):
        await _inject(_service(pdp, verifier))

    resolver.select.assert_awaited_once()
    resolver.load.assert_not_awaited()


@pytest.mark.asyncio
async def test_the_pdp_is_asked_about_the_selected_credential_for_this_call(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    resolver = _resolver(monkeypatch)
    pdp, verifier = _recording()

    with pytest.raises(_LoadedError):
        await _inject(
            _service(pdp, verifier),
            allowed_credential_ids={"cred_abc"},
            trace_id="trace_1",
            use_key="job_1",
        )

    [request] = pdp.requests
    assert request.identity is _IDENTITY
    assert request.api == _API
    assert request.credential_id == "cred_abc"
    assert request.use_key == "job_1"
    assert request.trace_id == "trace_1"
    # Delivery loads exactly the released credential, within the same boundary.
    [handle] = resolver.load.await_args.args
    assert handle.credential_id == "cred_abc"
    assert resolver.load.await_args.kwargs["allowed_credential_ids"] == {"cred_abc"}


@pytest.mark.asyncio
async def test_each_call_gets_its_own_binding(monkeypatch: pytest.MonkeyPatch) -> None:
    _resolver(monkeypatch)
    pdp, verifier = _recording()
    service = _service(pdp, verifier)

    for _ in range(2):
        with pytest.raises(_LoadedError):
            await _inject(service)

    first, second = pdp.requests
    assert first.binding != second.binding


@pytest.mark.asyncio
async def test_a_preselected_handle_is_released_too(monkeypatch: pytest.MonkeyPatch) -> None:
    resolver = _resolver(monkeypatch)
    pdp, verifier = _recording(refuse=True)

    with pytest.raises(_RefusedError):
        await _inject(_service(pdp, verifier), selected=_HANDLE)

    resolver.select.assert_not_awaited()
    resolver.load.assert_not_awaited()
    assert [r.credential_id for r in pdp.requests] == ["cred_abc"]


@pytest.mark.parametrize(
    "rewrite",
    [
        pytest.param({"credential_id": "cred_other"}, id="another-credential"),
        pytest.param({"agent_id": "agent_other"}, id="another-agent"),
        pytest.param({"api": APIReference(vendor="github", name="", version="")}, id="another-api"),
        pytest.param({"use_key": "job_other"}, id="another-job"),
        pytest.param({"binding": "bound-to-another-call"}, id="another-call"),
    ],
)
@pytest.mark.asyncio
async def test_a_decision_for_something_else_loads_nothing(
    monkeypatch: pytest.MonkeyPatch, rewrite: dict[str, object]
) -> None:
    resolver = _resolver(monkeypatch)
    pdp, verifier = _recording()
    pdp.rewrite = rewrite

    with pytest.raises(DeliveryDecisionRejectedError) as rejected:
        await _inject(_service(pdp, verifier))

    resolver.load.assert_not_awaited()
    assert rejected.value.type == "delivery_decision_rejected"


@pytest.mark.asyncio
async def test_a_decision_signed_by_another_key_loads_nothing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    resolver = _resolver(monkeypatch)
    pdp, _ = _recording()
    _, someone_elses_verifier = in_process_decision_keys()

    with pytest.raises(DeliveryDecisionRejectedError) as rejected:
        await _inject(_service(pdp, someone_elses_verifier))

    resolver.load.assert_not_awaited()
    assert rejected.value.extra == {"reason": "kid"}


@pytest.mark.asyncio
async def test_the_in_process_pdp_releases_end_to_end(monkeypatch: pytest.MonkeyPatch) -> None:
    resolver = _resolver(monkeypatch)
    spend = _spend(monkeypatch)

    signer, verifier = in_process_decision_keys()

    with pytest.raises(_LoadedError):
        await _inject(
            CredentialService(
                _ctx(),
                connect_registrations=_NoRegistrations(),
                pdp=_pdp(signer, "cred_abc"),
                verifier=verifier,
            ),
            use_key="job_1",
        )

    spend.assert_awaited_once_with(
        identity=_IDENTITY, credential_id="cred_abc", api=_API, use_key="job_1"
    )
    resolver.load.assert_awaited_once()


@pytest.mark.asyncio
async def test_the_in_process_pdp_spends_one_use_and_signs(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    spend = _spend(monkeypatch)
    signer, verifier = in_process_decision_keys()

    deriver = _Deriver("cred_abc")
    decision = await InProcessPdp(
        MagicMock(), signer, credential_deriver=deriver
    ).authorize_delivery(
        DeliveryRequest(
            identity=_IDENTITY, api=_API, credential_id="cred_abc", binding="nh", use_key="job_1"
        )
    )

    # The PDP asked about the agent it authenticated, for the API of this call.
    assert deriver.asked == [("agent_42", "stripe", "payments", "v1")]

    spend.assert_awaited_once_with(
        identity=_IDENTITY, credential_id="cred_abc", api=_API, use_key="job_1"
    )
    assert isinstance(decision, DeliveryDecision)
    claims = verifier.verify(
        decision.token,
        binding="nh",
        agent_id="agent_42",
        api=_API,
        credential_id="cred_abc",
        use_key="job_1",
    )
    assert claims.jti == decision.jti


@pytest.mark.asyncio
async def test_the_in_process_pdp_refuses_a_credential_the_agent_is_not_bound_to(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _no_connect_guidance(monkeypatch)
    spend = _spend(monkeypatch)
    signer, _ = in_process_decision_keys()

    with pytest.raises(CredentialNotProvisionedError):
        await _pdp(signer, "cred_abc").authorize_delivery(
            DeliveryRequest(identity=_IDENTITY, api=_API, credential_id="cred_other", binding="nh")
        )

    spend.assert_not_awaited()


@pytest.mark.asyncio
async def test_an_agent_bound_to_nothing_is_refused_whatever_the_caller_claims(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _no_connect_guidance(monkeypatch)
    spend = _spend(monkeypatch)
    signer, _ = in_process_decision_keys()

    with pytest.raises(CredentialNotProvisionedError):
        await _pdp(signer).authorize_delivery(
            DeliveryRequest(identity=_IDENTITY, api=_API, credential_id="cred_abc", binding="nh")
        )

    spend.assert_not_awaited()


@pytest.mark.parametrize("holds", [True, False])
@pytest.mark.asyncio
async def test_an_ended_binding_is_a_renewal_hold_and_spends_nothing(
    monkeypatch: pytest.MonkeyPatch, holds: bool
) -> None:
    spend = _spend(monkeypatch)
    signer, _ = in_process_decision_keys()
    ended = EndedBinding(
        credential_id="cred_abc", name="abc", reason="end_date", holds=holds, active=True
    )

    outcome = await _pdp(signer, ended=(ended,)).authorize_delivery(
        DeliveryRequest(identity=_IDENTITY, api=_API, credential_id="cred_abc", binding="nh")
    )

    assert outcome == RenewalHold(api=_API, credential_id="cred_abc", holds=holds)
    spend.assert_not_awaited()


@pytest.mark.asyncio
async def test_a_binding_ended_on_an_inactive_credential_is_not_provisioned(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _no_connect_guidance(monkeypatch)
    spend = _spend(monkeypatch)
    signer, _ = in_process_decision_keys()
    ended = EndedBinding(
        credential_id="cred_abc", name="abc", reason="end_date", holds=True, active=False
    )

    with pytest.raises(CredentialNotProvisionedError):
        await _pdp(signer, ended=(ended,)).authorize_delivery(
            DeliveryRequest(identity=_IDENTITY, api=_API, credential_id="cred_abc", binding="nh")
        )

    spend.assert_not_awaited()


@pytest.mark.asyncio
async def test_an_out_of_boundary_handle_is_a_424(monkeypatch: pytest.MonkeyPatch) -> None:
    resolver = _resolver(monkeypatch)
    spend = _spend(monkeypatch)
    # The 424 arm looks for an open connect session; there is none.
    monkeypatch.setattr(
        "jentic_one.broker.services.policy.failures.open_session_provisioning_url",
        AsyncMock(return_value=None),
    )

    signer, verifier = in_process_decision_keys()

    with pytest.raises(CredentialNotProvisionedError):
        await _inject(
            CredentialService(
                _ctx(),
                connect_registrations=_NoRegistrations(),
                pdp=_pdp(signer, "cred_abc"),
                verifier=verifier,
            ),
            selected=_HANDLE.model_copy(update={"credential_id": "cred_other"}),
            allowed_credential_ids={"cred_abc"},
        )

    spend.assert_not_awaited()
    resolver.load.assert_not_awaited()


class _NoRegistrations:
    async def list_active(self) -> tuple[ConnectableRegistration, ...]:
        return ()


_REQUEST = {
    "request_method": "POST",
    "request_url": "https://api.stripe.com/v1/charges",
    "request_body": b'{"a":1}',
}


@pytest.mark.asyncio
async def test_the_pdp_is_told_the_request_and_a_bound_decision_loads_the_credential(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    resolver = _resolver(monkeypatch)
    pdp, verifier = _recording()

    with pytest.raises(_LoadedError):
        await _inject(_service(pdp, verifier), **_REQUEST)

    assert pdp.requests[0].request == RequestDigest.of(
        method="POST", url="https://api.stripe.com/v1/charges", body=b'{"a":1}'
    )
    resolver.load.assert_awaited_once()


@pytest.mark.parametrize(
    ("rewrite", "reason"),
    [
        ({"request": None}, "claim:req"),
        (
            {"request": RequestDigest.of(method="POST", url="https://evil.test/", body=b"x")},
            "request",
        ),
        ({"agent_token_sha256": "f" * 64}, "agent_token"),
    ],
)
@pytest.mark.asyncio
async def test_a_decision_not_bound_to_this_request_or_token_loads_nothing(
    monkeypatch: pytest.MonkeyPatch, rewrite: dict[str, object], reason: str
) -> None:
    resolver = _resolver(monkeypatch)
    pdp, verifier = _recording()
    pdp.rewrite = rewrite

    with pytest.raises(DeliveryDecisionRejectedError) as rejected:
        await _inject(_service(pdp, verifier), **_REQUEST)

    resolver.load.assert_not_awaited()
    assert rejected.value.extra == {"reason": reason}


@pytest.mark.asyncio
async def test_the_in_process_pdp_binds_the_agent_token_and_caps_the_decision_by_the_deadline(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _spend(monkeypatch)
    signer, verifier = in_process_decision_keys()
    identity = _IDENTITY.model_copy(update={"auth_token_sha256": "a" * 64})
    digest = RequestDigest.of(method="GET", url="https://api.stripe.com/v1/x", body=None)

    with bind_request_deadline(5):
        decision = await _pdp(signer, "cred_abc").authorize_delivery(
            DeliveryRequest(
                identity=identity,
                api=_API,
                credential_id="cred_abc",
                binding="nh",
                request=digest,
            )
        )

    assert isinstance(decision, DeliveryDecision)
    claims = verifier.verify(
        decision.token,
        binding="nh",
        agent_id="agent_42",
        api=_API,
        credential_id="cred_abc",
        use_key=None,
        agent_token_sha256="a" * 64,
        request=digest,
    )
    assert claims.expires_at - int(time.time()) <= 6
    assert jwt.decode(decision.token, options={"verify_signature": False})["ath"] == "a" * 64


@pytest.mark.parametrize("holds", [True, False])
@pytest.mark.asyncio
async def test_losing_the_last_use_is_a_renewal_hold_outcome_and_releases_nothing(
    monkeypatch: pytest.MonkeyPatch, holds: bool
) -> None:
    spend = _spend(monkeypatch)
    spend.side_effect = uses_exhausted_denial(_API, credential_id="cred_abc", holds=holds)
    signer, _ = in_process_decision_keys()

    outcome = await _pdp(signer, "cred_abc").authorize_delivery(
        DeliveryRequest(identity=_IDENTITY, api=_API, credential_id="cred_abc", binding="nh")
    )

    assert outcome == RenewalHold(api=_API, credential_id="cred_abc", holds=holds)
    error = outcome.error() if isinstance(outcome, RenewalHold) else None
    assert isinstance(error, CredentialBindingExpiredError)
    assert (error.ended_credential_id, error.holds_for_renewal) == ("cred_abc", holds)


@pytest.mark.asyncio
async def test_delivery_raises_a_renewal_hold_and_loads_nothing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    resolver = _resolver(monkeypatch)

    class _HoldingPdp:
        async def authorize_delivery(self, request: DeliveryRequest) -> RenewalHold:
            return RenewalHold(api=request.api, credential_id=request.credential_id, holds=True)

    _, verifier = in_process_decision_keys()
    service = CredentialService(
        _ctx(), connect_registrations=_NoRegistrations(), pdp=_HoldingPdp(), verifier=verifier
    )

    with pytest.raises(CredentialBindingExpiredError) as expired:
        await _inject(service)

    resolver.load.assert_not_awaited()
    assert expired.value.ended_credential_id == "cred_abc"
    assert expired.value.holds_for_renewal is True
