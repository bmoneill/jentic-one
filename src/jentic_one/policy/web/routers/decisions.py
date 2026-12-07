"""The internal endpoints: who an agent is, and what it may do.

Both answer 200 with an outcome — an approval, a hold, or a denial the broker
would have raised in-process — so that any other status can only mean the
service failed to decide, which the broker's client treats as no decision. See
``broker/services/policy/wire.py``.
"""

from __future__ import annotations

from dataclasses import replace

from fastapi import APIRouter, Depends, Request

from jentic_one.broker.core.errors import (
    AgentAuthenticationFailedError,
    BrokerError,
    PayloadTooLargeError,
)
from jentic_one.broker.core.token_validation import TokenValidator
from jentic_one.broker.repos.job_repo import RunningJobs
from jentic_one.broker.services.policy.pdp import PolicyDecisionPoint, RenewalHold
from jentic_one.broker.services.policy.wire import (
    ACTOR_AUTHORITY_PATH,
    DELIVERY_PATH,
    EXECUTION_PATH,
    HOLD_PATH,
    IDENTITY_PATH,
    QUEUED_PATH,
    ActorAuthorityBody,
    ActorAuthorityOutcome,
    DeliveryOutcome,
    DeliveryRequestBody,
    ExecutionOutcome,
    ExecutionRequest,
    HoldOutcomeBody,
    HoldRequestBody,
    IdentityOutcome,
    IdentityRequest,
    QueuedOutcomeBody,
    QueuedRequestBody,
    WireDecision,
    WireError,
    WireExecutionAuthorization,
    WireHold,
    WireRenewalHold,
)
from jentic_one.policy.web.auth import require_internal_token
from jentic_one.shared.auth.errors import TokenValidationError
from jentic_one.shared.auth.identity import Identity
from jentic_one.shared.deadline import bind_request_deadline
from jentic_one.shared.jobs.protocols import QueuedExecutionVerdict
from jentic_one.shared.jobs.queued_denials import inactive_actor_problem, queued_execution_instance
from jentic_one.shared.models import ActorType


async def limit_body(request: Request) -> None:
    """Refuse a request larger than the service's cap, before reading any of it.

    The largest legitimate body is a hold's sealed payload, which the broker
    sizes from its own request caps (``policy_max_body_bytes``). A client that
    does not say how long its body is is refused too: nothing here streams.
    """
    cap: int = request.app.state.policy_max_body_bytes
    length = request.headers.get("content-length")
    if length is None or not length.isdigit():
        raise PayloadTooLargeError(
            "A request body of known length is required",
            type="length_required",
            instance=request.url.path,
        )
    if int(length) > cap:
        raise PayloadTooLargeError(
            f"Request body exceeds the {cap}-byte cap",
            type="payload_too_large",
            instance=request.url.path,
        )


router = APIRouter(dependencies=[Depends(require_internal_token), Depends(limit_body)])


def _pdp(request: Request) -> PolicyDecisionPoint:
    pdp: PolicyDecisionPoint = request.app.state.policy_pdp
    return pdp


async def _require_running_job(request: Request, job_id: str, identity: Identity) -> None:
    """Refuse a queued call whose actor is not the one a running job was enqueued by."""
    jobs: RunningJobs = request.app.state.policy_running_jobs
    if await jobs.actor(job_id) != (identity.sub, identity.actor_type.value):
        raise AgentAuthenticationFailedError(
            "No running job was enqueued by this actor", instance=request.url.path
        )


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
            else:
                # Queued work has no bearer: the identity it names must be the
                # one a running job was enqueued by.
                await _require_running_job(request, delivery.use_key, delivery.identity)
            outcome = await _pdp(request).authorize_delivery(delivery)
        except BrokerError as exc:
            return DeliveryOutcome(outcome="denied", error=WireError.of(exc))
    if isinstance(outcome, RenewalHold):
        return DeliveryOutcome(outcome="renewal_hold", renewal_hold=WireRenewalHold.of(outcome))
    return DeliveryOutcome(outcome="decision", decision=WireDecision.of(outcome))


@router.post(
    HOLD_PATH,
    operation_id="policyFileHold",
    include_in_schema=False,
)
async def file_hold(body: HoldRequestBody, request: Request) -> HoldOutcomeBody:
    """File (or join) a hold for a call that needs a human; the payload is stored unread."""
    with bind_request_deadline(body.deadline_s or 0):
        try:
            filing = body.to_filing()
            identity = await _authenticated(request, body.identity, body.agent_credential)
            filed = await _pdp(request).file_hold(replace(filing, identity=identity))
        except BrokerError as exc:
            return HoldOutcomeBody(outcome="denied", error=WireError.of(exc))
    return HoldOutcomeBody(outcome="filed", hold=WireHold.of(filed))


@router.post(
    QUEUED_PATH,
    operation_id="policyAuthorizeQueued",
    include_in_schema=False,
)
async def authorize_queued(body: QueuedRequestBody, request: Request) -> QueuedOutcomeBody:
    """Re-authorize a queued execution at run time, for the actor its running job names."""
    queued = body.request
    instance = queued_execution_instance(queued.upstream_url)
    with bind_request_deadline(body.deadline_s or 0):
        try:
            if queued.job_id is None:
                raise AgentAuthenticationFailedError(
                    "A queued authorization must name its job", instance=request.url.path
                )
            await _require_running_job(
                request,
                queued.job_id,
                Identity(sub=queued.actor_id, actor_type=ActorType(queued.actor_type)),
            )
        except (BrokerError, ValueError):
            return QueuedOutcomeBody(
                verdict=QueuedExecutionVerdict(
                    allowed=False, problem=inactive_actor_problem(instance)
                )
            )
        verdict = await request.app.state.policy_queued_authorizer.authorize(queued)
    return QueuedOutcomeBody(verdict=verdict)


@router.post(
    ACTOR_AUTHORITY_PATH,
    operation_id="policyActorAuthority",
    include_in_schema=False,
)
async def actor_authority(body: ActorAuthorityBody, request: Request) -> ActorAuthorityOutcome:
    """Whether an enqueuing actor is still active and still holds the permission asked about."""
    with bind_request_deadline(body.deadline_s or 0):
        authority = await request.app.state.policy_actor_status.authority(
            actor_id=body.actor_id,
            actor_type=body.actor_type,
            permission=body.permission,
            auth_token_sha256=body.auth_token_sha256,
            auth_method=body.auth_method,
            oauth_client_id=body.oauth_client_id,
            oauth_grant_id=body.oauth_grant_id,
            session_generation=body.session_generation,
        )
    return ActorAuthorityOutcome(
        active=authority.active, holds_permission=authority.holds_permission
    )
