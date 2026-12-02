"""The broker's answers to credential selection that finds nothing usable.

Selection (``policy/selection.py``) raises plain credential errors; this maps
them to the broker taxonomy (424 / 400 / 409) with the agent directive that
tells the caller how to recover, and records the credential-health event.
Both the policy decision point's selection and delivery's load step render
their failures through it, so a call gets identical problem+json whichever
side refused it.
"""

from __future__ import annotations

import uuid
from collections.abc import Awaitable, Callable, Collection
from typing import Any

import structlog

from jentic_one.broker.core.directives import (
    AgentDirective,
    ambiguous_credential_binding_directive,
    api_connect_hint,
    api_connect_parameters,
    connect_parameters,
    credential_server_variable_mismatch_directive,
    suggested_permission_rules,
)
from jentic_one.broker.core.errors import (
    AmbiguousCredentialMatchError,
    InvalidCredentialNameError,
)
from jentic_one.broker.core.errors import (
    CredentialNotProvisionedError as DomainCredentialNotProvisionedError,
)
from jentic_one.broker.core.errors import (
    CredentialServerVariableMismatchError as DomainCredentialServerVariableMismatchError,
)
from jentic_one.broker.services.credentials.errors import (
    AmbiguousCredentialError,
    CredentialIdNotFoundError,
    CredentialNameNotFoundError,
    CredentialNotProvisionedError,
    CredentialServerVariableMismatchError,
)
from jentic_one.broker.services.policy.connect_target import resolve_connect_target
from jentic_one.broker.services.policy.provisioning import open_session_provisioning_url
from jentic_one.shared.access_guidance import ConnectTarget
from jentic_one.shared.auth.identity import Identity
from jentic_one.shared.broker.protocols import ConnectableRegistrationSourceProtocol
from jentic_one.shared.context import Context
from jentic_one.shared.events import emit_event_best_effort
from jentic_one.shared.models.events import EventSeverity, EventTag, EventType
from jentic_one.shared.schemas import APIReference

logger = structlog.get_logger()


class CredentialFailureMapper:
    """Maps selection and load failures to the broker taxonomy."""

    def __init__(
        self,
        ctx: Context,
        *,
        connect_registrations: ConnectableRegistrationSourceProtocol | None = None,
    ) -> None:
        self._ctx = ctx
        # Shared OAuth-app registrations the 424 directive may suggest; ``None``
        # reads them from the control DB on the denial path.
        self._connect_registrations = connect_registrations

    async def run[T](
        self,
        api: APIReference,
        identity: Identity,
        call: Callable[[], Awaitable[T]],
        *,
        allowed_credential_ids: Collection[str] | None,
        method: str = "",
        path: str = "",
    ) -> T:
        """Run a resolver step, mapping its errors to the broker taxonomy.

        Shared by selection, loading and the combined path so every surface
        renders identical problem+json for the resolve-phase failures
        (424/400/409).
        """
        try:
            return await call()
        except CredentialServerVariableMismatchError as exc:
            # Ordered before the generic 424: a credential exists here, so the
            # connect-flow directive that one builds cannot fix the call.
            await self.emit(
                type=EventType.CREDENTIAL_NOT_PROVISIONED,
                summary=(
                    f"No credential scoped to this request's server variables for '{api.vendor}'"
                ),
                identity=identity,
            )
            raise self._server_variable_mismatch(api, exc) from exc
        except CredentialNotProvisionedError as exc:
            await self.emit(
                type=EventType.CREDENTIAL_NOT_PROVISIONED,
                summary=f"No credential provisioned for '{api.vendor}'",
                identity=identity,
            )
            raise await self.not_provisioned(
                api,
                identity,
                connect=await self.connect_target(api),
                suggested_rules=suggested_permission_rules(method=method, path=path),
            ) from exc
        except CredentialNameNotFoundError as exc:
            raise InvalidCredentialNameError(
                detail=str(exc),
                type="credential_name_not_found",
                extra={"candidates": [c.model_dump(mode="json") for c in exc.candidates]},
            ) from exc
        except CredentialIdNotFoundError as exc:
            # The Jentic-Credential-Id tie-breaker named a credential that is not
            # among the caller's covering candidates. Same class of caller error
            # as a bad Jentic-Credential-Name (fix the header value and retry) —
            # candidates carried so the caller can pick a valid id.
            raise InvalidCredentialNameError(
                detail=str(exc),
                type="credential_id_not_found",
                extra={"candidates": [c.model_dump(mode="json") for c in exc.candidates]},
            ) from exc
        except AmbiguousCredentialError as exc:
            # On the direct-binding path (allowed set present) the candidates are
            # the caller's own bound credentials — a *binding* ambiguity resolved
            # with the Jentic-Credential-Id header — so it gets the Phase-2 wire
            # type + directive. The legacy unfiltered path keeps its vocabulary.
            if allowed_credential_ids is not None:
                raise AmbiguousCredentialMatchError(
                    detail=str(exc),
                    type="ambiguous_credential_binding",
                    extra={"candidates": [c.model_dump(mode="json") for c in exc.candidates]},
                    directive=ambiguous_credential_binding_directive(
                        [c.id for c in exc.candidates]
                    ),
                ) from exc
            raise AmbiguousCredentialMatchError(
                detail=str(exc),
                type="ambiguous_credential",
                extra={"candidates": [c.model_dump(mode="json") for c in exc.candidates]},
            ) from exc

    async def emit(
        self,
        *,
        type: str,
        summary: str,
        identity: Identity,
        credential_owner: str | None = None,
        tags: set[EventTag] | None = None,
        requires_action: bool = False,
        data: dict[str, Any] | None = None,
    ) -> None:
        """Emit a credential-health event on the admin DB (best-effort).

        ``actor_id`` is the identity whose request hit the failure. When the
        failure concerns a resolved credential, ``credential_owner`` names its
        owner as the event's ``created_by`` so the owner sees it under
        owner-scoped event reads; otherwise ``created_by`` is the actor.
        """
        try:
            async with self._ctx.admin_db.transaction() as session:
                await emit_event_best_effort(
                    session,
                    type=type,
                    severity=EventSeverity.WARNING,
                    summary=summary,
                    created_by=credential_owner or identity.sub,
                    actor_id=identity.sub,
                    actor_type=identity.actor_type.value,
                    tags=tags,
                    requires_action=requires_action,
                    data=data,
                )
        except Exception:
            logger.warning("telemetry_emit_failed", event_type=type, exc_info=True)

    async def connect_target(self, api: APIReference) -> ConnectTarget | None:
        """The connect target the 424 suggests, resolved before the error is built."""
        return await resolve_connect_target(
            self._ctx, api, registrations=self._connect_registrations
        )

    @staticmethod
    def _server_variable_mismatch(
        api: APIReference, exc: CredentialServerVariableMismatchError
    ) -> DomainCredentialServerVariableMismatchError:
        """Build the 424 for a credential ruled out on its server-variable scope.

        The candidates are the caller's own bound credentials — the injection
        boundary (``allowed_credential_ids``) and the coverage check both ran
        before the server-variable filter — so reporting their scopes tells an
        operator the value that caused the refusal without disclosing anything
        the caller cannot already read through the control API.

        ``detail`` names only the **requested** values. A denied queued
        execution persists this body on its job result
        (``queued_authorization.py``), so the candidates ride as an extension
        member the caller reads deliberately rather than in the one-line
        summary.
        """
        scoped_values = [c.server_variables or {} for c in exc.candidates]
        if exc.unresolved:
            detail = (
                f"No credential for '{api.vendor}' applies because the request URL does not "
                f"determine its server-variable values"
            )
            problem_type = "credential_server_variables_unresolved"
        else:
            asked = ", ".join(f"{k}={v!r}" for k, v in sorted(exc.requested.items()))
            detail = f"No credential provisioned for '{api.vendor}' scoped to {asked}"
            problem_type = "credential_server_variable_mismatch"
        return DomainCredentialServerVariableMismatchError(
            detail=detail,
            type=problem_type,
            extra={
                "intent_id": f"intent_{uuid.uuid4().hex}",
                "server_variables": exc.requested,
                "conflicting_variables": exc.conflicting,
                "candidates": [c.model_dump(mode="json") for c in exc.candidates],
            },
            directive=credential_server_variable_mismatch_directive(
                vendor=api.vendor,
                requested=exc.requested,
                conflicting=exc.conflicting,
                scoped_values=scoped_values,
                unresolved=exc.unresolved,
            ),
        )

    async def not_provisioned(
        self,
        api: APIReference,
        identity: Identity,
        *,
        connect: ConnectTarget | None,
        suggested_rules: list[dict[str, Any]] | None = None,
    ) -> DomainCredentialNotProvisionedError:
        """Build the 424 with a ``prompt_human`` directive enabling a human handoff.

        When the denied agent already has an open connect session for the API,
        the directive carries its owner deep link as ``provisioning_url`` and
        tells the agent to relay it rather than start another connect (no
        ``suggested_command`` / ``connect``). Otherwise, when a vendor-registry
        entry or a shared OAuth-app registration covers the API (``connect``),
        the provisioning leg is agent-initiable — the directive carries a
        runnable ``parameters.suggested_command`` (``jentic connect <key>``,
        the connect key, never the API identity), the structured
        ``parameters.connect`` and the prose teaches the relay loop. With no
        such target but ``control.connect.manual_flows_enabled`` on, the API
        itself is the target (``jentic connect --api …`` and
        ``parameters.connect.api``). Otherwise the ask stays with the
        operator (same pattern as the 403
        ``no_credential_binding`` directive); approval stays human either way.
        ``parameters.vendor`` is the API's vendor axis, not a connect key.
        """
        intent_id = f"intent_{uuid.uuid4().hex}"
        provisioning_url = await open_session_provisioning_url(
            self._ctx, identity=identity, api=api
        )
        params: dict[str, object] = {
            "intent_id": intent_id,
            "vendor": api.vendor,
            **connect_parameters(None if provisioning_url else connect, suggested_rules),
        }
        connect_command = connect.cli_command() if connect is not None else None
        # Off every connect target, the API itself is the connect target when
        # the deployment takes API connect requests (the control gate).
        connect_api = (
            connect is None
            and self._ctx.config.control.connect.manual_flows_enabled
            and bool(api.vendor and api.name and api.version)
        )
        if connect_api and not provisioning_url:
            params.update(
                api_connect_parameters(vendor=api.vendor, name=api.name, version=api.version)
            )

        if provisioning_url:
            params["provisioning_url"] = provisioning_url
            instruction = (
                f"No credential is connected for '{api.vendor}' yet, and your request to "
                "connect one is still waiting for your human operator. Do not start "
                f"another: relay {provisioning_url} to them to approve it, then retry once "
                "they confirm."
            )
        elif connect_command:
            instruction = (
                f"No credential is connected for '{api.vendor}'. Start connecting one "
                f"yourself: run `{connect_command}` (or call the "
                "request_connection tool) and relay the approval_url to your human "
                "operator — they approve it in the browser; you cannot. Once they "
                "confirm, verify the new binding with whoami and retry."
            )
        elif connect_api:
            hint = api_connect_hint(vendor=api.vendor, name=api.name, version=api.version)
            instruction = (
                f"No credential is connected for '{api.vendor}'. Start the request "
                f"yourself: {hint}, and relay the approval_url to your human operator — "
                "a human enters the credential in the browser, which can take a while, so "
                "end your turn and retry later."
            )
        else:
            instruction = (
                f"No credential is connected for '{api.vendor}'; "
                "ask the user to connect the account before retrying."
            )

        return DomainCredentialNotProvisionedError(
            detail=f"No credential provisioned for '{api.vendor}'.",
            type="credential_not_provisioned",
            extra={"intent_id": intent_id},
            directive=AgentDirective(
                strategy="prompt_human",
                parameters=params,
                human_readable_instruction=instruction,
            ),
        )
