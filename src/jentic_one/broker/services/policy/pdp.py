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
from collections.abc import Collection, Mapping
from dataclasses import dataclass
from typing import Protocol, runtime_checkable

from jentic_one.broker.core.delivery_decision import (
    DecisionSigner,
    RequestDigest,
    in_process_decision_keys,
)
from jentic_one.broker.core.errors import CredentialBindingExpiredError
from jentic_one.broker.services.credentials.errors import CredentialNotProvisionedError
from jentic_one.broker.services.policy.authorization import (
    ExecutionAuthorization,
    authorize_execution,
)
from jentic_one.broker.services.policy.binding_use import BindingUseSpender, uses_exhausted_denial
from jentic_one.broker.services.policy.holds import FiledHold, HoldFiling, file_held_call
from jentic_one.shared.auth.identity import Identity
from jentic_one.shared.broker.protocols import (
    AgentRuleEvaluatorProtocol,
    CredentialDeriverProtocol,
)
from jentic_one.shared.context import Context
from jentic_one.shared.deadline import remaining_budget
from jentic_one.shared.events import emit_decision_issued, valid_trace_id_or_none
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
    #: Owner of the credential, for attributing the decision's audit event.
    credential_owner: str | None = None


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
class DeliveryAuthorizer(Protocol):
    """What credential delivery asks: may this selected credential be released for this call?"""

    async def authorize_delivery(self, request: DeliveryRequest) -> DeliveryDecision | RenewalHold:
        """Approve delivering ``request.credential_id`` for this call, or say why not."""
        ...


@runtime_checkable
class PolicyDecisionPoint(DeliveryAuthorizer, Protocol):
    """Decides what a caller may do, and whether credential delivery may go ahead."""

    async def authorize_execution(
        self,
        *,
        identity: Identity,
        api: APIReference,
        operation_id: str | None,
        method: str,
        path: str,
        instance: str,
        credential_name: str | None = None,
        credential_id: str | None = None,
        request_server_variables: Mapping[str, str] | None = None,
        server_variables_unresolved: bool = False,
        upstream_url: str | None = None,
        trace_id: str | None = None,
        operation_path: str | None = None,
        spec_operation_id: str | None = None,
    ) -> ExecutionAuthorization:
        """Authorize one execution: derive the caller's bindings, select a credential, apply rules.

        Reads metadata only and raises the broker denial taxonomy
        (403 / 409 / 424) when the call is not allowed; see
        :func:`~jentic_one.broker.services.policy.authorization.authorize_execution`.
        The verdict names the credential selected and the boundary (the
        credentials the caller is bound to) delivery must stay inside.
        """
        ...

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

    async def file_hold(self, filing: HoldFiling) -> FiledHold:
        """File (or join) a hold for a call that needs a human, and say where to review it.

        Writes the held job, its approval and ``execution.approval_requested``
        in one transaction. The sealed payload is stored, never read. Raises the
        broker's denials: the agent's pending cap, or (for a renewal) the one
        already waiting or already refused.
        """
        ...


class InProcessPdp:
    """The PDP running inside the broker process: today's policy code, behind the seam.

    It signs with *signer*, whose key delivery's verifier pins.
    """

    def __init__(
        self,
        ctx: Context,
        signer: DecisionSigner,
        *,
        credential_deriver: CredentialDeriverProtocol | None = None,
        agent_rule_evaluator: AgentRuleEvaluatorProtocol | None = None,
    ) -> None:
        self._ctx = ctx
        self._signer = signer
        # Only needed to authorize executions; a PDP built to release
        # credentials alone (delivery's default) has neither.
        self._deriver = credential_deriver
        self._rules = agent_rule_evaluator

    @classmethod
    def with_policy(
        cls,
        ctx: Context,
        *,
        credential_deriver: CredentialDeriverProtocol,
        agent_rule_evaluator: AgentRuleEvaluatorProtocol,
    ) -> InProcessPdp:
        """A PDP that authorizes executions as well, signing with a key of its own."""
        signer, _ = in_process_decision_keys()
        return cls(
            ctx,
            signer,
            credential_deriver=credential_deriver,
            agent_rule_evaluator=agent_rule_evaluator,
        )

    async def authorize_execution(
        self,
        *,
        identity: Identity,
        api: APIReference,
        operation_id: str | None,
        method: str,
        path: str,
        instance: str,
        credential_name: str | None = None,
        credential_id: str | None = None,
        request_server_variables: Mapping[str, str] | None = None,
        server_variables_unresolved: bool = False,
        upstream_url: str | None = None,
        trace_id: str | None = None,
        operation_path: str | None = None,
        spec_operation_id: str | None = None,
    ) -> ExecutionAuthorization:
        if self._deriver is None or self._rules is None:
            raise RuntimeError("this PDP was built without a credential deriver and rule evaluator")
        return await authorize_execution(
            ctx=self._ctx,
            identity=identity,
            api=api,
            operation_id=operation_id,
            method=method,
            path=path,
            instance=instance,
            credential_deriver=self._deriver,
            agent_rule_evaluator=self._rules,
            credential_name=credential_name,
            credential_id=credential_id,
            request_server_variables=request_server_variables,
            server_variables_unresolved=server_variables_unresolved,
            upstream_url=upstream_url,
            trace_id=trace_id,
            operation_path=operation_path,
            spec_operation_id=spec_operation_id,
        )

    async def file_hold(self, filing: HoldFiling) -> FiledHold:
        return await file_held_call(self._ctx, filing)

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
        async with self._ctx.admin_db.transaction() as session:
            await emit_decision_issued(
                session,
                jti=jti,
                agent_id=request.identity.sub,
                actor_type=request.identity.actor_type.value,
                credential_id=request.credential_id,
                api_vendor=request.api.vendor,
                api_name=request.api.name,
                api_version=request.api.version,
                use_key=request.use_key,
                actor_name=request.identity.actor_name,
                credential_owner=request.credential_owner,
                trace_id=valid_trace_id_or_none(request.trace_id),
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
