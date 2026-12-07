"""The policy decision protocol on the wire: what the broker and a ``policy`` service exchange.

Three requests, all JSON over the service's internal API:

* **identity** (``/internal/v1/identity``): authenticate an agent's bearer and
  return the identity it stands for. The service validates tokens itself, so
  the broker needs no token tables;

* **execution** (``/internal/v1/decisions/execution``): authorize one call —
  derive the caller's bindings, select a credential, apply the rules;
* **delivery** (``/internal/v1/decisions/delivery``): sign the decision that
  releases one selected credential for one call.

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
from typing import Any, Literal

from pydantic import BaseModel

from jentic_one.broker.core import errors as broker_errors
from jentic_one.broker.core.delivery_decision import RequestDigest
from jentic_one.broker.core.directives import AgentDirective
from jentic_one.broker.core.errors import BrokerError
from jentic_one.broker.services.policy.authorization import ExecutionAuthorization
from jentic_one.broker.services.policy.handle import CredentialHandle
from jentic_one.broker.services.policy.pdp import (
    DeliveryDecision,
    DeliveryRequest,
    RenewalHold,
)
from jentic_one.shared.auth.identity import Identity
from jentic_one.shared.broker.execution import ErrorOrigin
from jentic_one.shared.broker.protocols import RuleVerdict
from jentic_one.shared.schemas import APIReference

EXECUTION_PATH = "/internal/v1/decisions/execution"
DELIVERY_PATH = "/internal/v1/decisions/delivery"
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
