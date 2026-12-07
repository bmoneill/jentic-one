"""The policy decision protocol on the wire: what the broker and a ``policy`` service exchange.

Three requests, all JSON over the service's internal API:

* **identity** (``/internal/v1/identity``): authenticate an agent's bearer and
  return the identity it stands for. The service validates tokens itself, so
  the broker needs no token tables;

* **execution** (``/internal/v1/decisions/execution``): authorize one call —
  derive the caller's bindings, select a credential, apply the rules;
* **delivery** (``/internal/v1/decisions/delivery``): sign the decision that
  releases one selected credential for one call;
* **hold** (``/internal/v1/decisions/hold``): file a call that needs a human.
  The request's contents never travel: the broker sends the payload it sealed
  with its own key (opaque to the service) and a fingerprint of the request.

A *decision outcome* — an approval, a hold, a denial — is always an HTTP 200
whose body says which. Any other status means the service failed to decide,
and the client treats that as "no decision" (503 ``policy_unavailable``). That
keeps a refusal the agent should see apart from an outage that must never be
mistaken for one, and apart from one that must never be mistaken for an approval.

A denial travels as the broker error the in-process PDP would have raised —
class, problem ``type``, detail, extension members, agent directive — so a
remote decision renders to the agent exactly as a local one does. The class is
looked up by name among the broker's own errors; a name this version does not
know is treated as no decision rather than guessed at.
"""

from __future__ import annotations

import inspect
from collections.abc import Collection, Mapping
from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel

from jentic_one.broker.core import errors as broker_errors
from jentic_one.broker.core.delivery_decision import RequestDigest
from jentic_one.broker.core.directives import AgentDirective
from jentic_one.broker.core.errors import BrokerError, CredentialBindingExpiredError
from jentic_one.broker.services.policy.authorization import ExecutionAuthorization
from jentic_one.broker.services.policy.handle import CredentialHandle
from jentic_one.broker.services.policy.holds import FiledHold, HoldFiling
from jentic_one.broker.services.policy.pdp import (
    DeliveryDecision,
    DeliveryRequest,
    RenewalHold,
)
from jentic_one.shared.auth.identity import Identity
from jentic_one.shared.broker.execution import ErrorOrigin
from jentic_one.shared.broker.protocols import RuleVerdict
from jentic_one.shared.jobs.hold import HoldOutcome
from jentic_one.shared.jobs.protocols import QueuedExecutionRequest, QueuedExecutionVerdict
from jentic_one.shared.schemas import APIReference

EXECUTION_PATH = "/internal/v1/decisions/execution"
DELIVERY_PATH = "/internal/v1/decisions/delivery"
HOLD_PATH = "/internal/v1/decisions/hold"
QUEUED_PATH = "/internal/v1/decisions/queued"
ACTOR_AUTHORITY_PATH = "/internal/v1/actor-authority"
IDENTITY_PATH = "/internal/v1/identity"

#: Instance attributes that carry state beyond the base error's constructor
#: arguments, and survive the wire when they are plain values.
_PLAIN = (str, int, float, bool, type(None))
_BASE_ATTRS = frozenset(
    {
        "detail",
        "type",
        "extra",
        "origin",
        "directive",
        "headers",
        "instance",
        "pre_send",
        "local_only",
    }
)

_ERROR_CLASSES: Mapping[str, type[BrokerError]] = {
    name: cls
    for name, cls in vars(broker_errors).items()
    if inspect.isclass(cls) and issubclass(cls, BrokerError)
}


class WireError(BaseModel):
    """A broker error, as a PDP that refused sends it."""

    error_class: str
    detail: str
    type: str
    extra: dict[str, Any] = {}
    origin: str = ErrorOrigin.BROKER.value
    directive: AgentDirective | None = None
    headers: dict[str, str] = {}
    instance: str | None = None
    pre_send: bool = False
    local_only: bool = False
    attrs: dict[str, Any] = {}

    @classmethod
    def of(cls, exc: BrokerError) -> WireError:
        return cls(
            error_class=type(exc).__name__,
            detail=exc.detail,
            type=exc.type,
            extra=exc.extra,
            origin=str(exc.origin),
            directive=exc.directive,
            headers=exc.headers,
            instance=exc.instance,
            pre_send=exc.pre_send,
            local_only=exc.local_only,
            attrs={
                name: value
                for name, value in vars(exc).items()
                if name not in _BASE_ATTRS and isinstance(value, _PLAIN)
            },
        )

    def to_error(self) -> BrokerError:
        """The error this describes, or ``ValueError`` when this version does not know its class."""
        cls = _ERROR_CLASSES.get(self.error_class)
        if cls is None:
            raise ValueError(f"unknown broker error class {self.error_class!r}")
        error = cls.__new__(cls)
        # The base initializer sets every standard attribute whatever the
        # subclass's own signature asks for; the rest come back as recorded.
        BrokerError.__init__(
            error,
            self.detail,
            type=self.type,
            extra=self.extra,
            origin=ErrorOrigin(self.origin),
            directive=self.directive,
            headers=self.headers,
            instance=self.instance,
            pre_send=self.pre_send,
            local_only=self.local_only,
        )
        for name, value in self.attrs.items():
            setattr(error, name, value)
        return error


class WireRequestDigest(BaseModel):
    method: str
    url: str
    body_sha256: str

    @classmethod
    def of(cls, digest: RequestDigest | None) -> WireRequestDigest | None:
        if digest is None:
            return None
        return cls(method=digest.method, url=digest.url, body_sha256=digest.body_sha256)

    def to_digest(self) -> RequestDigest:
        return RequestDigest(method=self.method, url=self.url, body_sha256=self.body_sha256)


class IdentityRequest(BaseModel):
    """An agent's bearer, for the service to authenticate."""

    credential: str


class IdentityOutcome(BaseModel):
    """Whether the bearer authenticated, and as whom."""

    outcome: Literal["authenticated", "rejected"]
    identity: Identity | None = None


class ExecutionRequest(BaseModel):
    """``authorize_execution``'s arguments; ``deadline_s`` is the caller's remaining budget.

    ``agent_credential`` is the bearer the agent presented. When it is set the
    service authenticates it itself and decides for *that* identity; the
    ``identity`` the broker also sent is ignored.
    """

    identity: Identity
    agent_credential: str | None = None
    api: APIReference
    operation_id: str | None
    method: str
    path: str
    instance: str
    credential_name: str | None = None
    credential_id: str | None = None
    request_server_variables: dict[str, str] | None = None
    server_variables_unresolved: bool = False
    upstream_url: str | None = None
    trace_id: str | None = None
    operation_path: str | None = None
    spec_operation_id: str | None = None
    deadline_s: float | None = None


class WireExecutionAuthorization(BaseModel):
    allowed_credential_ids: list[str]
    selected_credential: CredentialHandle
    verdict: RuleVerdict
    matched_rule_id: str | None = None

    @classmethod
    def of(cls, authorization: ExecutionAuthorization) -> WireExecutionAuthorization:
        return cls(
            allowed_credential_ids=list(authorization.allowed_credential_ids),
            selected_credential=authorization.selected_credential,
            verdict=authorization.verdict,
            matched_rule_id=authorization.matched_rule_id,
        )

    def to_authorization(self) -> ExecutionAuthorization:
        return ExecutionAuthorization(
            allowed_credential_ids=self.allowed_credential_ids,
            selected_credential=self.selected_credential,
            verdict=self.verdict,
            matched_rule_id=self.matched_rule_id,
        )


class ExecutionOutcome(BaseModel):
    outcome: Literal["authorized", "denied"]
    authorization: WireExecutionAuthorization | None = None
    error: WireError | None = None


class DeliveryRequestBody(BaseModel):
    """A :class:`DeliveryRequest` on the wire; ``deadline_s`` is the caller's remaining budget.

    ``agent_credential`` is as on :class:`ExecutionRequest`. Only queued work
    (``use_key`` set) has none: a job outlives the request's bearer, so its
    identity is rebuilt by the broker's worker until ``kind: queued`` moves
    that behind the service too.
    """

    identity: Identity
    agent_credential: str | None = None
    api: APIReference
    credential_id: str
    binding: str
    allowed_credential_ids: list[str] | None = None
    use_key: str | None = None
    trace_id: str | None = None
    credential_owner: str | None = None
    request: WireRequestDigest | None = None
    deadline_s: float | None = None

    @classmethod
    def of(
        cls,
        request: DeliveryRequest,
        *,
        deadline_s: float | None,
        agent_credential: str | None = None,
    ) -> DeliveryRequestBody:
        allowed: Collection[str] | None = request.allowed_credential_ids
        return cls(
            identity=request.identity,
            agent_credential=agent_credential,
            api=request.api,
            credential_id=request.credential_id,
            binding=request.binding,
            allowed_credential_ids=None if allowed is None else sorted(allowed),
            use_key=request.use_key,
            trace_id=request.trace_id,
            credential_owner=request.credential_owner,
            request=WireRequestDigest.of(request.request),
            deadline_s=deadline_s,
        )

    def to_request(self) -> DeliveryRequest:
        return DeliveryRequest(
            identity=self.identity,
            api=self.api,
            credential_id=self.credential_id,
            binding=self.binding,
            allowed_credential_ids=self.allowed_credential_ids,
            use_key=self.use_key,
            trace_id=self.trace_id,
            credential_owner=self.credential_owner,
            request=None if self.request is None else self.request.to_digest(),
        )


class WireDecision(BaseModel):
    token: str
    jti: str
    agent_id: str
    credential_id: str
    api: APIReference
    use_key: str | None = None
    trace_id: str | None = None

    @classmethod
    def of(cls, decision: DeliveryDecision) -> WireDecision:
        return cls(
            token=decision.token,
            jti=decision.jti,
            agent_id=decision.agent_id,
            credential_id=decision.credential_id,
            api=decision.api,
            use_key=decision.use_key,
            trace_id=decision.trace_id,
        )

    def to_decision(self) -> DeliveryDecision:
        return DeliveryDecision(
            token=self.token,
            jti=self.jti,
            agent_id=self.agent_id,
            credential_id=self.credential_id,
            api=self.api,
            use_key=self.use_key,
            trace_id=self.trace_id,
        )


class WireRenewalHold(BaseModel):
    api: APIReference
    credential_id: str
    holds: bool

    @classmethod
    def of(cls, hold: RenewalHold) -> WireRenewalHold:
        return cls(api=hold.api, credential_id=hold.credential_id, holds=hold.holds)

    def to_hold(self) -> RenewalHold:
        return RenewalHold(api=self.api, credential_id=self.credential_id, holds=self.holds)


class DeliveryOutcome(BaseModel):
    outcome: Literal["decision", "renewal_hold", "denied"]
    decision: WireDecision | None = None
    renewal_hold: WireRenewalHold | None = None
    error: WireError | None = None


class HoldRequestBody(BaseModel):
    """A :class:`HoldFiling` on the wire; ``deadline_s`` is the caller's remaining budget.

    ``agent_credential`` is as on :class:`ExecutionRequest`: the service
    authenticates it itself and files the hold for *that* agent.
    """

    identity: Identity
    agent_credential: str | None = None
    credential_id: str
    matched_rule_id: str | None = None
    api_vendor: str
    api_name: str
    api_version: str
    operation_id: str | None = None
    method: str
    path: str
    fingerprint: str
    trace_id: str | None = None
    execution_id: str
    payload: dict[str, Any]
    instance: str
    ended: WireError | None = None
    review_base: str = ""
    deadline_s: float | None = None

    @classmethod
    def of(
        cls, filing: HoldFiling, *, deadline_s: float | None, agent_credential: str | None
    ) -> HoldRequestBody:
        return cls(
            identity=filing.identity,
            agent_credential=agent_credential,
            credential_id=filing.credential_id,
            matched_rule_id=filing.matched_rule_id,
            api_vendor=filing.api_vendor,
            api_name=filing.api_name,
            api_version=filing.api_version,
            operation_id=filing.operation_id,
            method=filing.method,
            path=filing.path,
            fingerprint=filing.fingerprint,
            trace_id=filing.trace_id,
            execution_id=filing.execution_id,
            payload=filing.payload,
            instance=filing.instance,
            ended=None if filing.ended is None else WireError.of(filing.ended),
            review_base=filing.review_base,
            deadline_s=deadline_s,
        )

    def to_filing(self) -> HoldFiling:
        ended: CredentialBindingExpiredError | None = None
        if self.ended is not None:
            error = self.ended.to_error()
            if not isinstance(error, CredentialBindingExpiredError):
                raise ValueError("a hold's ended binding is not a binding-expired error")
            ended = error
        return HoldFiling(
            identity=self.identity,
            credential_id=self.credential_id,
            matched_rule_id=self.matched_rule_id,
            api_vendor=self.api_vendor,
            api_name=self.api_name,
            api_version=self.api_version,
            operation_id=self.operation_id,
            method=self.method,
            path=self.path,
            fingerprint=self.fingerprint,
            trace_id=self.trace_id,
            execution_id=self.execution_id,
            payload=self.payload,
            instance=self.instance,
            ended=ended,
            review_base=self.review_base,
        )


class WireHold(BaseModel):
    job_id: str
    approval_id: str
    expires_at: datetime
    execution_id: str | None = None
    joined: bool
    explained: bool = False
    review_url: str

    @classmethod
    def of(cls, filed: FiledHold) -> WireHold:
        hold = filed.hold
        return cls(
            job_id=hold.job_id,
            approval_id=hold.approval_id,
            expires_at=hold.expires_at,
            execution_id=hold.execution_id,
            joined=hold.joined,
            explained=hold.explained,
            review_url=filed.review_url,
        )

    def to_filed(self) -> FiledHold:
        return FiledHold(
            hold=HoldOutcome(
                job_id=self.job_id,
                approval_id=self.approval_id,
                expires_at=self.expires_at,
                execution_id=self.execution_id,
                joined=self.joined,
                explained=self.explained,
            ),
            review_url=self.review_url,
        )


class HoldOutcomeBody(BaseModel):
    outcome: Literal["filed", "denied"]
    hold: WireHold | None = None
    error: WireError | None = None


class QueuedRequestBody(BaseModel):
    """A queued execution to re-authorize at run time; ``deadline_s`` is the caller's budget.

    ``request.job_id`` must name a running job enqueued by ``request.actor_id``:
    the service checks, so a broker cannot ask on behalf of an actor that has no
    job to run.
    """

    request: QueuedExecutionRequest
    deadline_s: float | None = None


class QueuedOutcomeBody(BaseModel):
    verdict: QueuedExecutionVerdict


class ActorAuthorityBody(BaseModel):
    """The worker's live read of whether an enqueuing actor may still execute."""

    actor_id: str
    actor_type: str
    permission: str
    auth_token_sha256: str | None = None
    auth_method: str | None = None
    oauth_client_id: str | None = None
    oauth_grant_id: str | None = None
    session_generation: int | None = None
    deadline_s: float | None = None


class ActorAuthorityOutcome(BaseModel):
    active: bool
    holds_permission: bool
