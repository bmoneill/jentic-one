"""Credential orchestration — the broker-side ``CredentialInjector``.

Extracts the resolve → refresh → inject sequence out of the web edge so the
**same** path is shared by the sync router and the async worker (via the shared
``CredentialInjector`` protocol — ``shared/jobs/`` never imports ``broker/``).

The service is transport-neutral in shape (it returns a shared ``InjectedAuth``)
but owns the credential-error → broker-domain-exception mapping so both
call-sites get identical problem+json semantics.
"""

from __future__ import annotations

from collections.abc import Awaitable, Callable, Collection, Mapping
from typing import Any

import structlog

from jentic_one.broker.core.delivery_decision import (
    DecisionClaims,
    DecisionRejectedError,
    DecisionVerifier,
    RequestDigest,
    in_process_decision_keys,
    new_request_nonce,
    nonce_binding,
)
from jentic_one.broker.core.directives import (
    AgentDirective,
)
from jentic_one.broker.core.encryption_errors import (
    encryption_access_denied_error,
    encryption_unavailable_error,
)
from jentic_one.broker.core.errors import (
    CredentialEncryptionUnavailableError,
    CredentialNeedsReconnectError,
    CredentialRefreshTransientError,
    CredentialUndecryptableError,
    DeliveryDecisionRejectedError,
)
from jentic_one.broker.core.injection import inject_auth, injection_decrypts
from jentic_one.broker.services.credentials.errors import (
    CredentialNotProvisionedError,
    RefreshInvalidGrantError,
    RefreshTransientError,
    RefreshUndecryptableError,
)
from jentic_one.broker.services.credentials.refresh import TokenRefresher
from jentic_one.broker.services.credentials.resolver import (
    CredentialResolver,
    ResolvedCredential,
)
from jentic_one.broker.services.policy.failures import CredentialFailureMapper
from jentic_one.broker.services.policy.handle import CredentialCandidateFilter, CredentialHandle
from jentic_one.broker.services.policy.pdp import (
    DeliveryAuthorizer,
    DeliveryDecision,
    DeliveryRequest,
    InProcessPdp,
    RenewalHold,
)
from jentic_one.shared.auth.identity import Identity
from jentic_one.shared.broker.protocols import ConnectableRegistrationSourceProtocol
from jentic_one.shared.context import Context
from jentic_one.shared.crypto import (
    DecryptionError,
    EncryptionAccessDeniedError,
    EncryptionUnavailableError,
)
from jentic_one.shared.crypto.service import backend_name
from jentic_one.shared.deadline import within_encryption_deadline
from jentic_one.shared.events import (
    emit_credential_access,
    summary_label,
    valid_trace_id_or_none,
)
from jentic_one.shared.jobs.protocols import InjectedAuth
from jentic_one.shared.models.api_identity import CredentialScope
from jentic_one.shared.models.credentials import CredentialType
from jentic_one.shared.models.events import ErrorSource, EventTag, EventType
from jentic_one.shared.schemas import APIReference

logger = structlog.get_logger()

_EMPTY = InjectedAuth(headers={}, query_params={}, cookies={})


class CredentialService:
    """Broker-side ``CredentialInjector``: resolve, refresh, decrypt, inject.

    Implements the shared ``CredentialInjector`` protocol so it can be injected
    into the async worker without ``shared/jobs/`` importing ``broker/``.
    """

    def __init__(
        self,
        ctx: Context,
        *,
        connect_registrations: ConnectableRegistrationSourceProtocol | None = None,
        candidate_scopes_out: dict[str, CredentialScope] | None = None,
        pdp: DeliveryAuthorizer | None = None,
        verifier: DecisionVerifier | None = None,
    ) -> None:
        self._ctx = ctx
        # Where delivery asks for its release, and how it checks the signed
        # answer. In-process by default, with a key that never leaves this
        # object; a PDP run elsewhere comes with a verifier pinning its keys.
        if pdp is None:
            signer, verifier = in_process_decision_keys()
            pdp = InProcessPdp(ctx, signer)
        elif verifier is None:
            raise ValueError("a delivery authorizer needs a DecisionVerifier pinning its keys")
        self._pdp: DeliveryAuthorizer = pdp
        self._verifier: DecisionVerifier = verifier
        # Shared OAuth-app registrations the 424 directive may suggest; ``None``
        # reads them from the control DB on the denial path.
        self._failures = CredentialFailureMapper(ctx, connect_registrations=connect_registrations)
        self._candidate_scopes_out = candidate_scopes_out

    async def inject(
        self,
        *,
        api_vendor: str,
        api_name: str,
        api_version: str,
        identity: Identity,
        credential_name: str | None = None,
        credential_id: str | None = None,
        allowed_credential_ids: Collection[str] | None = None,
        trace_id: str | None = None,
        selected: CredentialHandle | None = None,
        request_server_variables: Mapping[str, str] | None = None,
        server_variables_unresolved: bool = False,
        use_key: str | None = None,
        request_method: str | None = None,
        request_url: str | None = None,
        request_body: bytes | None = None,
    ) -> InjectedAuth:
        """Resolve + inject the credential for the API tuple.

        Returns an empty ``InjectedAuth`` when the API tuple has no vendor (no
        credential path). Credential failures are mapped to broker-domain
        exceptions (424/409/401/502) so both call-sites render identical
        problem+json.

        ``credential_id`` / ``allowed_credential_ids`` are the direct-binding
        path (theme-5 Phase 2): the allowed set is the **injection boundary**
        (Q-02 — only credentials the caller is bound to may resolve; ``None``
        keeps the legacy unfiltered behaviour, an empty set denies all), and the
        id is the authoritative ``Jentic-Credential-Id`` tie-breaker. When the
        boundary is active an ambiguity maps to ``ambiguous_credential_binding``
        (candidates are the caller's own bound credentials) instead of the
        legacy ``ambiguous_credential``.

        ``trace_id`` is stamped onto the ``CREDENTIAL_ACCESSED`` audit event so
        an operator inspecting an execution can join the credential-use record
        back to the specific execution that triggered it (#740). Optional so
        non-execution call-sites (e.g. bind-time probes) don't
        have to fabricate one. A malformed value degrades to an uncorrelated
        event rather than failing the injection (#903).

        ``use_key`` names the unit of work the call belongs to (a queued job):
        the binding's use is charged once per key, so a retry of the same job
        never spends another one.

        ``request_method`` / ``request_url`` / ``request_body`` describe the
        upstream call about to be sent. The policy decision is bound to them
        and to the agent token in ``identity``, and delivery refuses one that
        does not match; without a method and URL the decision binds no request.

        ``selected`` short-circuits selection: the sync router's direct path
        already ran :meth:`select` (it needed the credential id for rule
        evaluation *before* any secret is read). Injection then loads the
        material of that one credential only, re-reading its row by id and
        checking it against ``allowed_credential_ids`` and the API, so the
        handle is never trusted for more than which row to read.
        """
        if not api_vendor:
            return _EMPTY

        api = APIReference(vendor=api_vendor, name=api_name or "", version=api_version or "")
        resolver = self._resolver()
        if selected is not None:
            handle = selected
        else:
            select = resolver.select
            handle = await self._mapped(
                api,
                identity,
                lambda: select(
                    api=api,
                    caller=identity.sub,
                    credential_name=credential_name,
                    credential_id=credential_id,
                    allowed_credential_ids=allowed_credential_ids,
                    request_server_variables=request_server_variables,
                    server_variables_unresolved=server_variables_unresolved,
                ),
                allowed_credential_ids=allowed_credential_ids,
            )
        # The PDP releases the one credential this call may use before any of
        # its material is read. Every call through a binding is a use of it,
        # whether or not it then succeeds, so the release spends that use (and
        # restarts the idle clock) here; losing the race for the last use is
        # refused like any ended binding.
        #
        # The release comes back signed and bound to a nonce minted here for
        # this call, and is verified before anything is loaded: delivery acts
        # on the PDP's signed word, for this call only, and only once.
        nonce = new_request_nonce()
        digest = (
            RequestDigest.of(method=request_method, url=request_url, body=request_body)
            if request_method and request_url
            else None
        )
        release = DeliveryRequest(
            identity=identity,
            api=api,
            credential_id=handle.credential_id,
            binding=nonce_binding(nonce),
            allowed_credential_ids=allowed_credential_ids,
            use_key=use_key,
            trace_id=trace_id,
            request=digest,
            credential_owner=handle.created_by,
        )
        authorize = self._pdp.authorize_delivery
        decision = await self._mapped(
            api,
            identity,
            lambda: authorize(release),
            allowed_credential_ids=allowed_credential_ids,
        )
        if isinstance(decision, RenewalHold):
            # Nothing is released: the route holds the call for renewal or refuses it.
            raise decision.error()
        claims = self._verified(
            decision,
            binding=release.binding,
            identity=identity,
            api=api,
            handle=handle,
            use_key=use_key,
            request=digest,
        )
        load = resolver.load
        resolved = await self._mapped(
            api,
            identity,
            lambda: load(handle, api=api, allowed_credential_ids=allowed_credential_ids),
            allowed_credential_ids=allowed_credential_ids,
        )
        try:
            try:
                access_token: str | None = None
                if resolved.wire_type == CredentialType.OAUTH2:
                    access_token = await TokenRefresher(self._ctx).ensure_fresh(
                        resolved=resolved, caller=identity.sub
                    )

                if injection_decrypts(resolved):
                    # Decrypting the secret columns waits on the encryption backend;
                    # bound it (the token read above bounds itself) by the deadline.
                    # Name the backend first: building it can fail, and the call to
                    # inject must not be created until it is about to be awaited.
                    backend = backend_name(self._ctx.encryption)
                    result = await within_encryption_deadline(
                        inject_auth(resolved, ctx=self._ctx, access_token=access_token),
                        backend=backend,
                    )
                else:
                    # Nothing to decrypt: never touch ctx.encryption, which a
                    # deployment without a keyset cannot build.
                    result = await inject_auth(resolved, ctx=self._ctx, access_token=access_token)
            except (DecryptionError, RefreshUndecryptableError) as exc:
                # A blob resolved by id/name but its ciphertext will not
                # decrypt: the encryption key that produced it is gone (a
                # reinstall regenerated it under the same key id, a hand
                # rotation dropped the retired entry, or a DB was restored
                # under a different key). The agent cannot self-recover —
                # only an operator can re-add the credential — so map to a
                # dedicated 424 with a prompt_human directive and flag the
                # event requires_action so it reaches the Action Inbox
                # (unlike not_provisioned/refresh_failed, no agent-side
                # reconnect can fix this). Redaction: carry the credential
                # id (opaque, not a secret) in extra; never ciphertext or
                # key material.
                await self._emit_credential_failure(
                    type=EventType.CREDENTIAL_UNDECRYPTABLE,
                    summary=(
                        f"Credential {summary_label(resolved.name, resolved.credential_id)} "
                        f"cannot be decrypted for '{api.vendor}'"
                    ),
                    identity=identity,
                    credential_owner=resolved.created_by,
                    requires_action=True,
                    data={"credential_id": resolved.credential_id, "api_vendor": api.vendor},
                )
                raise CredentialUndecryptableError(
                    detail=(
                        f"Credential '{resolved.credential_id}' for "
                        f"'{api.vendor}' cannot be decrypted with the "
                        "configured encryption keys"
                    ),
                    type="credential_undecryptable",
                    extra={
                        "credential_id": resolved.credential_id,
                        "api_vendor": api.vendor,
                    },
                    directive=AgentDirective(
                        strategy="prompt_human",
                        parameters={
                            "credential_id": resolved.credential_id,
                            "vendor": api.vendor,
                        },
                        human_readable_instruction=(
                            f"The stored credential for '{api.vendor}' can "
                            "no longer be decrypted. Ask an operator to "
                            "remove and re-add it; retrying will not fix "
                            "this."
                        ),
                    ),
                ) from exc
            except EncryptionUnavailableError as exc:
                # Transient backend failure: the stored value is intact and the
                # request was not dispatched, so the agent may retry.
                raise self._encryption_unavailable(resolved, api, exc) from None
            except EncryptionAccessDeniedError as exc:
                # The backend refused the key: only an operator can restore
                # access. Name the backend, never key material. This records the
                # failure against the credential but is not an inbox item: one
                # denied grant fails every request that needs it, and the
                # backend reports it once per window as encryption.access_denied
                # (Context.report_access_denied), which is.
                await self._emit_credential_failure(
                    type=EventType.CREDENTIAL_UNDECRYPTABLE,
                    summary=(
                        f"Credential {summary_label(resolved.name, resolved.credential_id)} "
                        f"for '{api.vendor}' cannot be read: encryption backend "
                        f"'{exc.backend}' denied access"
                    ),
                    identity=identity,
                    credential_owner=resolved.created_by,
                    requires_action=False,
                    data={
                        "credential_id": resolved.credential_id,
                        "api_vendor": api.vendor,
                        "reason": "encryption_access_denied",
                        "backend": exc.backend,
                    },
                )
                raise encryption_access_denied_error(
                    exc,
                    detail=(
                        f"The encryption backend '{exc.backend}' denied access to "
                        f"credential '{resolved.credential_id}' for '{api.vendor}'"
                    ),
                    extra={
                        "credential_id": resolved.credential_id,
                        "api_vendor": api.vendor,
                    },
                    parameters={
                        "credential_id": resolved.credential_id,
                        "vendor": api.vendor,
                    },
                ) from None

            async with self._ctx.admin_db.transaction() as session:
                await emit_credential_access(
                    session,
                    actor_id=identity.sub,
                    actor_type=identity.actor_type.value,
                    credential_id=resolved.credential_id,
                    provider=resolved.provider,
                    wire_type=resolved.wire_type.value,
                    api_vendor=api.vendor,
                    api_name=api.name,
                    api_version=api.version,
                    credential_owner=resolved.created_by,
                    credential_name=resolved.name,
                    # The resolver that authenticated this caller already read
                    # the agent row, so the summary can name the actor the way
                    # it names the credential (#1543); empty degrades to the id.
                    actor_name=identity.actor_name,
                    # Sanitised: emit_event raises on a malformed trace_id, and
                    # a 500 here would fail the whole execute request (#903).
                    trace_id=valid_trace_id_or_none(trace_id),
                    decision_jti=claims.jti,
                )
            return InjectedAuth(
                headers=result.headers,
                query_params=result.query_params,
                cookies=result.cookies,
                server_variables=resolved.server_variables,
                credential_id=resolved.credential_id,
                credential_name=resolved.name,
                signing=result.signing,
            )
        except CredentialNotProvisionedError as exc:
            # Defensive: resolve-phase mapping lives in ``_mapped``; kept
            # here so a downstream raise (e.g. an unknown wire type surfacing
            # late) still renders the canonical 424 instead of a 500.
            await self._emit_credential_failure(
                type=EventType.CREDENTIAL_NOT_PROVISIONED,
                summary=f"No credential provisioned for '{api.vendor}'",
                identity=identity,
            )
            raise await self._failures.not_provisioned(
                api, identity, connect=await self._failures.connect_target(api)
            ) from exc
        except RefreshInvalidGrantError as exc:
            # Jentic-side auth failure: our OAuth refresh against the token
            # endpoint was rejected (invalid_grant). The auth source rides as a
            # tag on the single ``credential_refresh_failed`` event rather than a
            # separate ``auth_failure`` — the flat telemetry payload carries no
            # per-request correlation id, so two same-timestamp events would be
            # indistinguishable from two concurrent requests and permanently skew
            # the funnel (see #446 review, item 3). The upstream-rejected
            # (auth_thirdparty) half is not observable here — inject() prepares
            # auth but never makes the upstream call.
            await self._emit_credential_failure(
                type=EventType.CREDENTIAL_REFRESH_FAILED,
                summary=(
                    f"Credential {summary_label(resolved.name, resolved.credential_id)} "
                    f"refresh failed for '{api.vendor}'"
                ),
                identity=identity,
                credential_owner=resolved.created_by,
                tags={ErrorSource.AUTH_JENTIC},
            )
            raise CredentialNeedsReconnectError(
                detail=str(exc),
                type="credential_needs_reconnect",
                directive=AgentDirective(
                    strategy="prompt_human",
                    human_readable_instruction=(
                        "Your own access token is fine — do not re-authenticate and do not "
                        "retry this call as is. The stored credential this API uses was "
                        "revoked at the provider, so ask your operator to reconnect it in "
                        "the dashboard, then retry."
                    ),
                ),
            ) from exc
        except RefreshTransientError as exc:
            # ``str(exc)`` is the credential id + exception class only (the
            # refresher never forwards raw exception text); ``from None`` keeps
            # any chained provider/transport error out of rendered tracebacks.
            raise CredentialRefreshTransientError(
                detail=str(exc), type="refresh_transient_error"
            ) from None

    async def select(
        self,
        *,
        api_vendor: str,
        api_name: str,
        api_version: str,
        identity: Identity,
        credential_name: str | None = None,
        credential_id: str | None = None,
        allowed_credential_ids: Collection[str] | None = None,
        request_server_variables: Mapping[str, str] | None = None,
        server_variables_unresolved: bool = False,
        method: str = "",
        path: str = "",
        candidate_filter: CredentialCandidateFilter | None = None,
    ) -> CredentialHandle | None:
        """Credential selection only: no secret material, refresh, decrypt or audit.

        The direct-binding path (theme-5 Phase 2) must know *which* credential
        was selected **before** permission rules can be evaluated (rules are
        keyed on the ``(agent, credential)`` binding) — and enforcement must
        happen before any secret is touched or a ``CREDENTIAL_ACCESSED`` audit
        event fires. This runs the same selection + error mapping as
        :meth:`inject` and returns the selected credential's metadata (no
        ciphertext); pass it back to :meth:`inject` as ``selected``.

        ``method`` / ``path`` are the request's, for the 424 directive's
        ``suggested_rules``. ``candidate_filter`` narrows policy-applicable ties
        after credential-side applicability and specificity checks; explicit
        credential IDs bypass it.

        Returns ``None`` when the API tuple has no vendor (no credential path).
        """
        if not api_vendor:
            return None
        api = APIReference(vendor=api_vendor, name=api_name or "", version=api_version or "")
        select = self._resolver().select
        return await self._mapped(
            api,
            identity,
            lambda: select(
                api=api,
                caller=identity.sub,
                credential_name=credential_name,
                credential_id=credential_id,
                allowed_credential_ids=allowed_credential_ids,
                request_server_variables=request_server_variables,
                server_variables_unresolved=server_variables_unresolved,
                candidate_filter=candidate_filter,
            ),
            allowed_credential_ids=allowed_credential_ids,
            method=method,
            path=path,
        )

    def _verified(
        self,
        decision: DeliveryDecision,
        *,
        binding: str,
        identity: Identity,
        api: APIReference,
        handle: CredentialHandle,
        use_key: str | None,
        request: RequestDigest | None,
    ) -> DecisionClaims:
        """The decision's claims if it releases *handle* for this call; else a 503.

        A decision that fails verification means the PDP, or something between
        it and delivery, is not to be trusted. Nothing was loaded or sent, so
        fail closed with a retryable 503 and log which check failed (never the
        token).
        """
        try:
            return self._verifier.verify(
                decision.token,
                binding=binding,
                agent_id=identity.sub,
                api=api,
                credential_id=handle.credential_id,
                use_key=use_key,
                agent_token_sha256=identity.auth_token_sha256,
                request=request,
            )
        except DecisionRejectedError as exc:
            logger.warning(
                "delivery_decision_rejected",
                reason=exc.reason,
                agent_id=identity.sub,
                credential_id=handle.credential_id,
                api_vendor=api.vendor,
            )
            raise DeliveryDecisionRejectedError(
                detail="The policy decision for this call could not be verified",
                extra={"reason": exc.reason},
            ) from None

    def _resolver(self) -> CredentialResolver:
        if self._candidate_scopes_out is not None:
            return CredentialResolver(self._ctx, candidate_scopes_out=self._candidate_scopes_out)
        return CredentialResolver(self._ctx)

    def _mapped[T](
        self,
        api: APIReference,
        identity: Identity,
        call: Callable[[], Awaitable[T]],
        *,
        allowed_credential_ids: Collection[str] | None,
        method: str = "",
        path: str = "",
    ) -> Awaitable[T]:
        """Run a resolver step, mapping its errors to the broker taxonomy."""
        return self._failures.run(
            api,
            identity,
            call,
            allowed_credential_ids=allowed_credential_ids,
            method=method,
            path=path,
        )

    async def _emit_credential_failure(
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
        """Emit a credential-health event on the admin DB (best-effort)."""
        await self._failures.emit(
            type=type,
            summary=summary,
            identity=identity,
            credential_owner=credential_owner,
            tags=tags,
            requires_action=requires_action,
            data=data,
        )

    @staticmethod
    def _encryption_unavailable(
        resolved: ResolvedCredential, api: APIReference, exc: EncryptionUnavailableError
    ) -> CredentialEncryptionUnavailableError:
        """Build the retryable 503 for a transient encryption backend failure."""
        return encryption_unavailable_error(
            exc,
            detail=(
                f"The encryption backend '{exc.backend}' is temporarily unavailable; "
                f"credential '{resolved.credential_id}' for '{api.vendor}' could not be read"
            ),
            extra={"credential_id": resolved.credential_id, "api_vendor": api.vendor},
        )
