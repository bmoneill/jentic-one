"""Credential delivery asks the PDP before it reads any credential material.

``CredentialService.inject`` selects a credential (metadata only), asks the
policy decision point to release it, and only then loads that one row's
material. These tests pin the order and what the PDP is told; the use-spend
the in-process PDP performs runs against a real admin DB in
``tests/integration/test_grant_renewal_end_to_end.py``.
"""

from __future__ import annotations

from datetime import UTC, datetime
from unittest.mock import AsyncMock, MagicMock

import pytest

from jentic_one.broker.core.errors import CredentialNotProvisionedError
from jentic_one.broker.services.credentials.errors import (
    CredentialNotProvisionedError as NotProvisioned,
)
from jentic_one.broker.services.credentials.orchestrator import CredentialService
from jentic_one.broker.services.credentials.resolver import CredentialHandle
from jentic_one.broker.services.policy import (
    DeliveryDecision,
    DeliveryRequest,
    InProcessPdp,
    PolicyDecisionPoint,
)
from jentic_one.shared.auth.identity import Identity
from jentic_one.shared.broker.protocols import ConnectableRegistration
from jentic_one.shared.config import VendorRegistryConfig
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


class _RefusedError(Exception):
    """What the fake PDP raises to refuse a delivery."""


class _LoadedError(Exception):
    """Raised by the fake loader so a test can stop once material is reached."""


class _RecordingPdp:
    def __init__(self, *, refuse: bool = False) -> None:
        self.requests: list[DeliveryRequest] = []
        self._refuse = refuse

    async def authorize_delivery(self, request: DeliveryRequest) -> DeliveryDecision:
        self.requests.append(request)
        if self._refuse:
            raise _RefusedError
        return DeliveryDecision(
            agent_id=request.identity.sub,
            credential_id=request.credential_id,
            api=request.api,
            use_key=request.use_key,
            trace_id=request.trace_id,
        )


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


def test_the_in_process_pdp_is_a_policy_decision_point() -> None:
    assert isinstance(InProcessPdp(MagicMock()), PolicyDecisionPoint)


@pytest.mark.asyncio
async def test_a_refused_release_reads_no_material(monkeypatch: pytest.MonkeyPatch) -> None:
    resolver = _resolver(monkeypatch)
    pdp = _RecordingPdp(refuse=True)

    with pytest.raises(_RefusedError):
        await CredentialService(_ctx(), pdp=pdp).inject(
            api_vendor="stripe", api_name="payments", api_version="v1", identity=_IDENTITY
        )

    resolver.select.assert_awaited_once()
    resolver.load.assert_not_awaited()


@pytest.mark.asyncio
async def test_the_pdp_is_asked_about_the_selected_credential_for_this_call(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    resolver = _resolver(monkeypatch)
    pdp = _RecordingPdp()

    with pytest.raises(_LoadedError):
        await CredentialService(_ctx(), pdp=pdp).inject(
            api_vendor="stripe",
            api_name="payments",
            api_version="v1",
            identity=_IDENTITY,
            allowed_credential_ids={"cred_abc"},
            trace_id="trace_1",
            use_key="job_1",
        )

    [request] = pdp.requests
    assert request.identity is _IDENTITY
    assert request.api == _API
    assert request.credential_id == "cred_abc"
    assert set(request.allowed_credential_ids or ()) == {"cred_abc"}
    assert request.use_key == "job_1"
    assert request.trace_id == "trace_1"
    # Delivery loads exactly the released credential, within the same boundary.
    [handle] = resolver.load.await_args.args
    assert handle.credential_id == "cred_abc"
    assert resolver.load.await_args.kwargs["allowed_credential_ids"] == {"cred_abc"}


@pytest.mark.asyncio
async def test_a_preselected_handle_is_released_too(monkeypatch: pytest.MonkeyPatch) -> None:
    resolver = _resolver(monkeypatch)
    pdp = _RecordingPdp(refuse=True)

    with pytest.raises(_RefusedError):
        await CredentialService(_ctx(), pdp=pdp).inject(
            api_vendor="stripe",
            api_name="payments",
            api_version="v1",
            identity=_IDENTITY,
            selected=_HANDLE,
        )

    resolver.select.assert_not_awaited()
    resolver.load.assert_not_awaited()
    assert [r.credential_id for r in pdp.requests] == ["cred_abc"]


@pytest.mark.asyncio
async def test_the_in_process_pdp_spends_one_use_and_releases(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    spend = AsyncMock()
    monkeypatch.setattr(
        "jentic_one.broker.services.policy.pdp.BindingUseSpender",
        lambda ctx: MagicMock(spend=spend),
    )

    decision = await InProcessPdp(MagicMock()).authorize_delivery(
        DeliveryRequest(
            identity=_IDENTITY,
            api=_API,
            credential_id="cred_abc",
            allowed_credential_ids={"cred_abc"},
            use_key="job_1",
        )
    )

    spend.assert_awaited_once_with(
        identity=_IDENTITY, credential_id="cred_abc", api=_API, use_key="job_1"
    )
    assert decision == DeliveryDecision(
        agent_id="agent_42", credential_id="cred_abc", api=_API, use_key="job_1"
    )


@pytest.mark.asyncio
async def test_the_in_process_pdp_refuses_a_credential_outside_the_boundary(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    spend = AsyncMock()
    monkeypatch.setattr(
        "jentic_one.broker.services.policy.pdp.BindingUseSpender",
        lambda ctx: MagicMock(spend=spend),
    )

    with pytest.raises(NotProvisioned):
        await InProcessPdp(MagicMock()).authorize_delivery(
            DeliveryRequest(
                identity=_IDENTITY,
                api=_API,
                credential_id="cred_other",
                allowed_credential_ids={"cred_abc"},
            )
        )

    spend.assert_not_awaited()


@pytest.mark.asyncio
async def test_an_out_of_boundary_handle_is_a_424(monkeypatch: pytest.MonkeyPatch) -> None:
    resolver = _resolver(monkeypatch)
    spend = AsyncMock()
    monkeypatch.setattr(
        "jentic_one.broker.services.policy.pdp.BindingUseSpender",
        lambda ctx: MagicMock(spend=spend),
    )
    # The 424 arm looks for an open connect session; there is none.
    monkeypatch.setattr(
        "jentic_one.broker.services.credentials.orchestrator.open_session_provisioning_url",
        AsyncMock(return_value=None),
    )

    with pytest.raises(CredentialNotProvisionedError):
        await CredentialService(_ctx(), connect_registrations=_NoRegistrations()).inject(
            api_vendor="stripe",
            api_name="payments",
            api_version="v1",
            identity=_IDENTITY,
            selected=_HANDLE.model_copy(update={"credential_id": "cred_other"}),
            allowed_credential_ids={"cred_abc"},
        )

    spend.assert_not_awaited()
    resolver.load.assert_not_awaited()


class _NoRegistrations:
    async def list_active(self) -> tuple[ConnectableRegistration, ...]:
        return ()
