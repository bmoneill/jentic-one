"""The internal endpoints: who an agent is, and what it may do.

Both answer 200 with an outcome — an approval, a hold, or a denial the broker
would have raised in-process — so that any other status can only mean the
service failed to decide, which the broker's client treats as no decision. See
``broker/services/policy/wire.py``.
"""

from __future__ import annotations

from dataclasses import replace

from fastapi import APIRouter, Depends, Request

from jentic_one.broker.core.errors import AgentAuthenticationFailedError, BrokerError
from jentic_one.broker.core.token_validation import TokenValidator
from jentic_one.broker.services.policy.pdp import PolicyDecisionPoint, RenewalHold
from jentic_one.broker.services.policy.wire import (
    DELIVERY_PATH,
    EXECUTION_PATH,
    IDENTITY_PATH,
    DeliveryOutcome,
    DeliveryRequestBody,
    ExecutionOutcome,
    ExecutionRequest,
    IdentityOutcome,
    IdentityRequest,
    WireDecision,
    WireError,
    WireExecutionAuthorization,
    WireRenewalHold,
)
from jentic_one.policy.web.auth import require_internal_token
from jentic_one.shared.auth.errors import TokenValidationError
from jentic_one.shared.auth.identity import Identity
from jentic_one.shared.deadline import bind_request_deadline

router = APIRouter(dependencies=[Depends(require_internal_token)])


def _pdp(request: Request) -> PolicyDecisionPoint:
    pdp: PolicyDecisionPoint = request.app.state.policy_pdp
    return pdp


async def _authenticated(request: Request, claimed: Identity, credential: str | None) -> Identity:
    """The identity to decide for: the one *this* service derives from the agent's bearer.

    The broker's claimed identity is used only for what the bearer does not
    carry (the request's ``origin``, derived from its User-Agent). A request
    with no bearer is refused by the caller, not here.
    """
    if credential is None:
        raise AgentAuthenticationFailedError(
            "The agent's credential is required for a policy decision",
            instance=request.url.path,
        )
    validator: TokenValidator = request.app.state.policy_token_validator
    try:
        resolved = await validator.validate(credential)
    except TokenValidationError as exc:
        raise AgentAuthenticationFailedError(
            "Invalid or expired access token", instance=request.url.path
        ) from exc
    return resolved.model_copy(update={"origin": claimed.origin})


@router.post(
    IDENTITY_PATH,
    operation_id="policyAuthenticateAgent",
    include_in_schema=False,
)
async def authenticate_agent(body: IdentityRequest, request: Request) -> IdentityOutcome:
    """Authenticate an agent's bearer, or say it does not authenticate.

    An unknown, revoked or expired token is a 200 ``rejected`` outcome, so that
    only a failure of the service itself is a non-200 the broker reads as
    "no answer".
    """
    validator: TokenValidator = request.app.state.policy_token_validator
    try:
        identity = await validator.validate(body.credential)
    except TokenValidationError:
        return IdentityOutcome(outcome="rejected")
    return IdentityOutcome(outcome="authenticated", identity=identity)


@router.post(
    EXECUTION_PATH,
    operation_id="policyDecideExecution",
    include_in_schema=False,
)
async def decide_execution(body: ExecutionRequest, request: Request) -> ExecutionOutcome:
    """Authorize one execution: derive bindings, select a credential, apply the rules."""
    # The caller's remaining budget bounds this decision (and the lifetime of
    # anything signed for it), not the service's own idea of a deadline.
    with bind_request_deadline(body.deadline_s or 0):
        try:
            identity = await _authenticated(request, body.identity, body.agent_credential)
            authorization = await _pdp(request).authorize_execution(
                identity=identity,
                api=body.api,
                operation_id=body.operation_id,
                method=body.method,
                path=body.path,
                instance=body.instance,
                credential_name=body.credential_name,
                credential_id=body.credential_id,
                request_server_variables=body.request_server_variables,
                server_variables_unresolved=body.server_variables_unresolved,
                upstream_url=body.upstream_url,
                trace_id=body.trace_id,
                operation_path=body.operation_path,
                spec_operation_id=body.spec_operation_id,
            )
        except BrokerError as exc:
            return ExecutionOutcome(outcome="denied", error=WireError.of(exc))
    return ExecutionOutcome(
        outcome="authorized", authorization=WireExecutionAuthorization.of(authorization)
    )


@router.post(
    DELIVERY_PATH,
    operation_id="policyDecideDelivery",
    include_in_schema=False,
)
async def decide_delivery(body: DeliveryRequestBody, request: Request) -> DeliveryOutcome:
    """Sign the decision that releases one selected credential for one call."""
    with bind_request_deadline(body.deadline_s or 0):
        try:
            delivery = body.to_request()
            # Queued work (``use_key``) has no bearer to re-check: the broker's
            # worker rebuilds its identity from the job until ``kind: queued``.
            if body.agent_credential is not None or delivery.use_key is None:
                identity = await _authenticated(request, body.identity, body.agent_credential)
                delivery = replace(delivery, identity=identity)
            outcome = await _pdp(request).authorize_delivery(delivery)
        except BrokerError as exc:
            return DeliveryOutcome(outcome="denied", error=WireError.of(exc))
    if isinstance(outcome, RenewalHold):
        return DeliveryOutcome(outcome="renewal_hold", renewal_hold=WireRenewalHold.of(outcome))
    return DeliveryOutcome(outcome="decision", decision=WireDecision.of(outcome))
