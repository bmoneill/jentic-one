"""The policy decision point (PDP) seen from credential delivery.

Credential delivery (the CDP: load, refresh, decrypt, inject) makes no policy
decision. Before it reads any credential material it asks the PDP for a
:class:`DeliveryDecision` naming the one credential it may deliver for this
call, and delivers that credential or none.

:class:`InProcessPdp` is the default: the decision is made in this process,
by the same code that ran before the split. A remote PDP (a separate
``policy`` surface) implements the same protocol, so delivery never depends
on where the decision was made.
"""

from __future__ import annotations

import math
from collections.abc import Collection
from dataclasses import dataclass
from typing import Protocol, runtime_checkable

from jentic_one.broker.core.delivery_decision import DecisionSigner, RequestDigest
from jentic_one.broker.core.errors import CredentialBindingExpiredError
from jentic_one.broker.services.credentials.errors import CredentialNotProvisionedError
from jentic_one.broker.services.policy.binding_use import BindingUseSpender, uses_exhausted_denial
from jentic_one.shared.auth.identity import Identity
from jentic_one.shared.context import Context
from jentic_one.shared.deadline import remaining_budget
from jentic_one.shared.schemas import APIReference


@dataclass(frozen=True, slots=True)
class DeliveryRequest:
    """What credential delivery asks the PDP to approve: one credential, one call.

    ``credential_id`` comes from a selection the PDP made (or, for queued
    work, re-made) for this call; ``allowed_credential_ids`` is the injection
    boundary it derived. ``use_key`` names the unit of work a queued call
    belongs to, so its retries are charged once. ``binding`` is the hash of a
    nonce delivery minted for this call; the decision carries it back as
    ``cnf``, so it is good for this call only. ``request`` is the upstream
    request about to be sent; the decision is bound to it, and to the agent
    token the identity was authenticated with.
    """

    identity: Identity
    api: APIReference
    credential_id: str
    binding: str
    allowed_credential_ids: Collection[str] | None = None
    use_key: str | None = None
    trace_id: str | None = None
    request: RequestDigest | None = None


@dataclass(frozen=True, slots=True)
class DeliveryDecision:
    """The PDP's approval to deliver one credential for one call.

    ``token`` is the signed decision (see ``broker/core/delivery_decision.py``);
    delivery verifies it and acts on its claims, not on the plain fields here,
    which are for logging. It reads the material of the credential the token
    names only, and only for this agent and API.
    """

    token: str
    jti: str
    agent_id: str
    credential_id: str
    api: APIReference
    use_key: str | None = None
    trace_id: str | None = None


@dataclass(frozen=True, slots=True)
class RenewalHold:
    """The PDP's outcome when another call took the binding's last use first.

    Not an approval: nothing is released. ``credential_id`` names the binding
    that ended, and ``holds`` says whether its owner may renew it (the call is
    then held for renewal) or the call is refused outright. It is plain data so
    a PDP running elsewhere can return it over the wire; :meth:`error` is the
    403 the execute route already turns into a hold or a refusal.
    """

    api: APIReference
    credential_id: str
    holds: bool

    def error(self) -> CredentialBindingExpiredError:
        return uses_exhausted_denial(self.api, credential_id=self.credential_id, holds=self.holds)


@runtime_checkable
class PolicyDecisionPoint(Protocol):
    """Decides whether credential delivery may go ahead for one call."""

    async def authorize_delivery(self, request: DeliveryRequest) -> DeliveryDecision | RenewalHold:
        """Approve delivering ``request.credential_id`` for this call, or say why not.

        A credential outside ``request.allowed_credential_ids`` is refused with
        ``CredentialNotProvisionedError``, as if selection had found none.

        Approving signs a decision bound to ``request.binding`` and spends one
        use of the agent's binding. A binding whose uses ran out meanwhile (the
        last use went to another call) returns a :class:`RenewalHold`, which
        delivery raises as ``CredentialBindingExpiredError`` for the execute
        route to turn into a renewal hold or a 403.
        """
        ...


class InProcessPdp:
    """The PDP running inside the broker process: today's policy code, behind the seam.

    It signs with *signer*, whose key delivery's verifier pins.
    """

    def __init__(self, ctx: Context, signer: DecisionSigner) -> None:
        self._ctx = ctx
        self._signer = signer

    async def authorize_delivery(self, request: DeliveryRequest) -> DeliveryDecision | RenewalHold:
        allowed = request.allowed_credential_ids
        if allowed is not None and request.credential_id not in set(allowed):
            # Selection never yields a credential outside the boundary it was
            # given; a request naming one did not come from a selection. Refuse
            # it as unprovisioned, before any use is spent.
            api = request.api
            raise CredentialNotProvisionedError(api.vendor, api.name, api.version)
        try:
            await BindingUseSpender(self._ctx).spend(
                identity=request.identity,
                credential_id=request.credential_id,
                api=request.api,
                use_key=request.use_key,
            )
        except CredentialBindingExpiredError as exc:
            if exc.ended_credential_id is None:
                raise
            return RenewalHold(
                api=request.api,
                credential_id=exc.ended_credential_id,
                holds=exc.holds_for_renewal,
            )
        # A decision never outlives the request's pre-dispatch deadline.
        budget = remaining_budget()
        token, jti = self._signer.sign(
            binding=request.binding,
            agent_id=request.identity.sub,
            api=request.api,
            credential_id=request.credential_id,
            use_key=request.use_key,
            trace_id=request.trace_id,
            agent_token_sha256=request.identity.auth_token_sha256,
            request=request.request,
            ttl_seconds=None if budget is None else math.ceil(budget),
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
