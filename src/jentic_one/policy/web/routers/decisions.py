"""The decision endpoints: what the broker asks, and the outcomes the service gives.

Both answer 200 with an outcome — an approval, a hold, or a denial the broker
would have raised in-process — so that any other status can only mean the
service failed to decide, which the broker's client treats as no decision. See
``broker/services/policy/wire.py``.
"""

from __future__ import annotations

from fastapi import APIRouter, Depends, Request

from jentic_one.broker.core.errors import BrokerError
from jentic_one.broker.services.policy.pdp import PolicyDecisionPoint, RenewalHold
from jentic_one.broker.services.policy.wire import (
    DELIVERY_PATH,
    EXECUTION_PATH,
    DeliveryOutcome,
    DeliveryRequestBody,
    ExecutionOutcome,
    ExecutionRequest,
    WireDecision,
    WireError,
    WireExecutionAuthorization,
    WireRenewalHold,
)
from jentic_one.policy.web.auth import require_internal_token
from jentic_one.shared.deadline import bind_request_deadline

router = APIRouter(dependencies=[Depends(require_internal_token)])


def _pdp(request: Request) -> PolicyDecisionPoint:
    pdp: PolicyDecisionPoint = request.app.state.policy_pdp
    return pdp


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
            authorization = await _pdp(request).authorize_execution(
                identity=body.identity,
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
            outcome = await _pdp(request).authorize_delivery(body.to_request())
        except BrokerError as exc:
            return DeliveryOutcome(outcome="denied", error=WireError.of(exc))
    if isinstance(outcome, RenewalHold):
        return DeliveryOutcome(outcome="renewal_hold", renewal_hold=WireRenewalHold.of(outcome))
    return DeliveryOutcome(outcome="decision", decision=WireDecision.of(outcome))
