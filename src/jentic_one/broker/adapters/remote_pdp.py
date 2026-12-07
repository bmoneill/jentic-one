"""The policy decision point as a separate ``policy`` service, reached over HTTP.

:class:`RemotePdp` implements the same protocol as the in-process PDP, so the
execute route and credential delivery do not know where a decision was made.
It fails closed: if the service cannot be reached, answers anything other than
a decision outcome, or sends an answer this version cannot read, the call is
refused with 503 ``policy_unavailable`` before any credential is read or any
request is sent. A refusal the service *decided* (a denial, a hold) arrives as
an ordinary outcome and is raised or returned exactly as the in-process PDP
would have.
"""

from __future__ import annotations

from collections.abc import Mapping

import httpx
import structlog
from pydantic import BaseModel, SecretStr, ValidationError

from jentic_one.broker.core.errors import PolicyUnavailableError
from jentic_one.broker.services.policy.authorization import ExecutionAuthorization
from jentic_one.broker.services.policy.holds import FiledHold, HoldFiling
from jentic_one.broker.services.policy.pdp import DeliveryDecision, DeliveryRequest, RenewalHold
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
    WireError,
)
from jentic_one.shared.auth.identity import Identity
from jentic_one.shared.config import PolicyConfig
from jentic_one.shared.deadline import remaining_budget
from jentic_one.shared.jobs.protocols import (
    ActorAuthority,
    QueuedExecutionRequest,
    QueuedExecutionVerdict,
)
from jentic_one.shared.schemas import APIReference
from jentic_one.shared.tracing import instrument_outbound_client

_logger = structlog.get_logger(__name__)

_RETRY_AFTER_S = "1"


def _presented(identity: Identity) -> str | None:
    """The bearer ``identity`` was authenticated with, to forward for the service to re-check."""
    secret = identity.presented_credential
    return None if secret is None else secret.get_secret_value()


def _unavailable(reason: str) -> PolicyUnavailableError:
    return PolicyUnavailableError(
        "The policy service could not make a decision for this request; nothing was sent",
        extra={"reason": reason},
        headers={"Retry-After": _RETRY_AFTER_S},
        pre_send=True,
    )


class RemotePdp:
    """Asks a ``policy`` service for each decision, over a pooled connection."""

    def __init__(self, client: httpx.AsyncClient, *, timeout_s: float) -> None:
        self._client = client
        self._timeout_s = timeout_s

    @classmethod
    def from_config(cls, policy: PolicyConfig) -> RemotePdp:
        """A client for the service at ``policy.url``, authenticated with the internal token."""
        if policy.internal_token is None:
            raise ValueError("policy.internal_token is required for a remote PDP")
        client = httpx.AsyncClient(
            base_url=policy.url,
            headers={"Authorization": f"Bearer {policy.internal_token.get_secret_value()}"},
            http2=True,
            # A decision is the service's own answer; a redirect is never one.
            follow_redirects=False,
            timeout=httpx.Timeout(policy.timeout_s),
            limits=httpx.Limits(max_connections=100, max_keepalive_connections=20),
        )
        instrument_outbound_client(client)
        return cls(client, timeout_s=policy.timeout_s)

    async def aclose(self) -> None:
        await self._client.aclose()

    async def resolve_access_token(self, token: str) -> Identity | None:
        """Ask the service who ``token`` is; ``None`` when it does not authenticate.

        Satisfies the token resolver the broker's edge caches, so a remote-mode
        broker validates agents without any token table of its own. The identity
        carries the token it was authenticated with, for the decision requests
        that follow.
        """
        budget = remaining_budget()
        outcome = await self._post(
            IDENTITY_PATH, IdentityRequest(credential=token), IdentityOutcome, budget
        )
        if outcome.outcome == "rejected":
            return None
        if outcome.identity is None:
            raise _unavailable("malformed_outcome")
        return outcome.identity.model_copy(update={"presented_credential": SecretStr(token)})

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
        budget = remaining_budget()
        body = ExecutionRequest(
            identity=identity,
            agent_credential=_presented(identity),
            api=api,
            operation_id=operation_id,
            method=method,
            path=path,
            instance=instance,
            credential_name=credential_name,
            credential_id=credential_id,
            request_server_variables=(
                None if request_server_variables is None else dict(request_server_variables)
            ),
            server_variables_unresolved=server_variables_unresolved,
            upstream_url=upstream_url,
            trace_id=trace_id,
            operation_path=operation_path,
            spec_operation_id=spec_operation_id,
            deadline_s=budget,
        )
        outcome = await self._post(EXECUTION_PATH, body, ExecutionOutcome, budget)
        if outcome.outcome == "denied":
            raise self._denial(outcome.error)
        if outcome.authorization is None:
            raise _unavailable("malformed_outcome")
        return outcome.authorization.to_authorization()

    async def authorize_delivery(self, request: DeliveryRequest) -> DeliveryDecision | RenewalHold:
        budget = remaining_budget()
        body = DeliveryRequestBody.of(
            request, deadline_s=budget, agent_credential=_presented(request.identity)
        )
        outcome = await self._post(DELIVERY_PATH, body, DeliveryOutcome, budget)
        if outcome.outcome == "denied":
            raise self._denial(outcome.error)
        if outcome.outcome == "renewal_hold" and outcome.renewal_hold is not None:
            return outcome.renewal_hold.to_hold()
        if outcome.outcome == "decision" and outcome.decision is not None:
            return outcome.decision.to_decision()
        raise _unavailable("malformed_outcome")

    async def authorize(self, request: QueuedExecutionRequest) -> QueuedExecutionVerdict:
        """Re-authorize a queued execution at run time (the worker's ``ExecutionAuthorizer``)."""
        budget = remaining_budget()
        outcome = await self._post(
            QUEUED_PATH,
            QueuedRequestBody(request=request, deadline_s=budget),
            QueuedOutcomeBody,
            budget,
        )
        return outcome.verdict

    async def authority(
        self,
        *,
        actor_id: str,
        actor_type: str,
        permission: str,
        auth_token_sha256: str | None = None,
        auth_method: str | None = None,
        oauth_client_id: str | None = None,
        oauth_grant_id: str | None = None,
        session_generation: int | None = None,
    ) -> ActorAuthority:
        """Whether the enqueuing actor may still execute (the worker's ``ActorStatusReader``)."""
        budget = remaining_budget()
        outcome = await self._post(
            ACTOR_AUTHORITY_PATH,
            ActorAuthorityBody(
                actor_id=actor_id,
                actor_type=actor_type,
                permission=permission,
                auth_token_sha256=auth_token_sha256,
                auth_method=auth_method,
                oauth_client_id=oauth_client_id,
                oauth_grant_id=oauth_grant_id,
                session_generation=session_generation,
                deadline_s=budget,
            ),
            ActorAuthorityOutcome,
            budget,
        )
        return ActorAuthority(active=outcome.active, holds_permission=outcome.holds_permission)

    async def file_hold(self, filing: HoldFiling) -> FiledHold:
        budget = remaining_budget()
        body = HoldRequestBody.of(
            filing, deadline_s=budget, agent_credential=_presented(filing.identity)
        )
        outcome = await self._post(HOLD_PATH, body, HoldOutcomeBody, budget)
        if outcome.outcome == "denied":
            raise self._denial(outcome.error)
        if outcome.hold is None:
            raise _unavailable("malformed_outcome")
        return outcome.hold.to_filed()

    def _denial(self, error: WireError | None) -> Exception:
        if error is None:
            return _unavailable("malformed_outcome")
        try:
            return error.to_error()
        except ValueError:
            # A refusal this version cannot name is still not an approval; it
            # is also not one to guess at.
            _logger.warning("policy_unknown_error_class", error_class=error.error_class)
            return _unavailable("unknown_error_class")

    async def _post[T: BaseModel](
        self, path: str, body: BaseModel, outcome_type: type[T], budget: float | None
    ) -> T:
        timeout = self._timeout_s if budget is None else min(self._timeout_s, budget)
        if timeout <= 0:
            raise _unavailable("deadline")
        try:
            response = await self._client.post(
                path,
                content=body.model_dump_json(),
                headers={"Content-Type": "application/json"},
                timeout=timeout,
            )
        except httpx.TimeoutException as exc:
            raise _unavailable("timeout") from exc
        except httpx.HTTPError as exc:
            raise _unavailable("unreachable") from exc
        if response.status_code != 200:
            _logger.warning("policy_service_error", path=path, status=response.status_code)
            raise _unavailable(f"status_{response.status_code}")
        try:
            return outcome_type.model_validate_json(response.content)
        except ValidationError as exc:
            raise _unavailable("malformed_outcome") from exc
