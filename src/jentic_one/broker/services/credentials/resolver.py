"""Credential resolver: selection (metadata) and material loading, kept apart.

Selecting a credential is a policy-side step: it reads credential headers only
and returns a :class:`CredentialHandle` that carries no secret material, so a
policy decision point never touches ciphertext. Loading the material is a
delivery-side step: :meth:`CredentialResolver.load` re-reads the row the
handle names, checks it still applies to the API, and only then reads its
secret columns.
"""

from __future__ import annotations

from collections.abc import Collection, Mapping
from datetime import datetime

from jentic_one.broker.services.credentials.errors import CredentialNotProvisionedError
from jentic_one.broker.services.policy.handle import CredentialCandidateFilter, CredentialHandle
from jentic_one.broker.services.policy.selection import CredentialSelector, scope_fields
from jentic_one.control.core.schema.credentials import Credential
from jentic_one.control.repos import CredentialRepository
from jentic_one.control.services.credentials.mapping import to_wire
from jentic_one.shared.context import Context
from jentic_one.shared.models.api_identity import (
    CredentialScope,
    canonical_credential_scope,
    credential_covers,
)
from jentic_one.shared.models.credentials import (
    CredentialLocation,
    CredentialType,
    StoredCredentialType,
)
from jentic_one.shared.schemas import APIReference


class ResolvedCredential(CredentialHandle):
    """A credential with its encrypted material loaded: enough data for inject_auth."""

    # bearer_token / api_key
    encrypted_secret: str | None = None

    # api_key injection params
    location: CredentialLocation | None = None
    field_name: str | None = None

    # basic
    username: str | None = None
    encrypted_password: str | None = None

    # oauth2 access token
    encrypted_access_token: str | None = None
    encrypted_refresh_token: str | None = None
    token_expires_at: datetime | None = None
    provider_account_ref: str | None = None

    # sigv4
    access_key_id: str | None = None
    encrypted_secret_access_key: str | None = None
    encrypted_session_token: str | None = None
    aws_region: str | None = None
    aws_service: str | None = None


class CredentialResolver:
    """Resolves a credential for an API tuple from the control DB."""

    def __init__(
        self,
        ctx: Context,
        *,
        candidate_scopes_out: dict[str, CredentialScope] | None = None,
    ) -> None:
        self._ctx = ctx
        self._candidate_scopes_out = candidate_scopes_out

    async def resolve(
        self,
        *,
        api: APIReference,
        caller: str,
        credential_name: str | None = None,
        credential_id: str | None = None,
        allowed_credential_ids: Collection[str] | None = None,
        request_server_variables: Mapping[str, str] | None = None,
        server_variables_unresolved: bool = False,
        candidate_filter: CredentialCandidateFilter | None = None,
    ) -> ResolvedCredential:
        """Select the credential for the API tuple, then load its material.

        :meth:`select` followed by loading the winner's material, for callers
        that both decide and deliver in one call (the selected row is already
        in hand, so it is not re-read). Arguments and errors are :meth:`select`'s.
        """
        credential = await self._selector().select_row(
            api=api,
            caller=caller,
            credential_name=credential_name,
            credential_id=credential_id,
            allowed_credential_ids=allowed_credential_ids,
            request_server_variables=request_server_variables,
            server_variables_unresolved=server_variables_unresolved,
            candidate_filter=candidate_filter,
        )
        return await self._load_row(credential)

    async def select(
        self,
        *,
        api: APIReference,
        caller: str,
        credential_name: str | None = None,
        credential_id: str | None = None,
        allowed_credential_ids: Collection[str] | None = None,
        request_server_variables: Mapping[str, str] | None = None,
        server_variables_unresolved: bool = False,
        candidate_filter: CredentialCandidateFilter | None = None,
    ) -> CredentialHandle:
        """Select a credential, reading no secret: :meth:`CredentialSelector.select`."""
        return await self._selector().select(
            api=api,
            caller=caller,
            credential_name=credential_name,
            credential_id=credential_id,
            allowed_credential_ids=allowed_credential_ids,
            request_server_variables=request_server_variables,
            server_variables_unresolved=server_variables_unresolved,
            candidate_filter=candidate_filter,
        )

    def _selector(self) -> CredentialSelector:
        return CredentialSelector(self._ctx, candidate_scopes_out=self._candidate_scopes_out)

    async def load(
        self,
        handle: CredentialHandle,
        *,
        api: APIReference,
        allowed_credential_ids: Collection[str] | None = None,
    ) -> ResolvedCredential:
        """Load the encrypted material of the credential *handle* names.

        The row is re-read by id: nothing in *handle* but the id is trusted, so
        a handle naming a row outside the injection boundary, a deactivated
        row, or one that no longer covers *api* loads nothing and raises
        :class:`CredentialNotProvisionedError`. Only that one row's secret
        columns are read.
        """
        if allowed_credential_ids is not None and handle.credential_id not in set(
            allowed_credential_ids
        ):
            raise CredentialNotProvisionedError(api.vendor, api.name, api.version)
        async with self._ctx.control_db.read_session() as session:
            credential = await CredentialRepository.get_header(session, handle.credential_id)
            if credential is None or not credential.active:
                raise CredentialNotProvisionedError(api.vendor, api.name, api.version)
            scope = canonical_credential_scope(
                vendor=credential.api_vendor,
                name=credential.api_name,
                version=credential.api_version,
            )
            if not credential_covers(scope, vendor=api.vendor, name=api.name, version=api.version):
                raise CredentialNotProvisionedError(api.vendor, api.name, api.version)
        return await self._load_row(credential)

    async def _load_row(self, credential: Credential) -> ResolvedCredential:
        """Read the secret material of *credential* (one row) and build the result."""
        async with self._ctx.control_db.read_session() as session:
            await CredentialRepository.load_material(session, [credential])
        stored_type = StoredCredentialType(credential.type)
        resolved = self._build_resolved(credential, to_wire(stored_type), stored_type)
        return resolved.model_copy(update=scope_fields(credential))

    def _build_resolved(
        self,
        credential: Credential,
        wire_type: CredentialType,
        stored_type: StoredCredentialType,
    ) -> ResolvedCredential:

        if wire_type == CredentialType.BEARER_TOKEN:
            tvc = credential.token_value_credential
            return ResolvedCredential(
                credential_id=credential.id,
                name=credential.name,
                created_by=credential.created_by,
                wire_type=wire_type,
                stored_type=stored_type,
                provider=credential.provider,
                server_variables=credential.server_variables,
                encrypted_secret=tvc.encrypted_token_value if tvc else None,
            )

        if wire_type == CredentialType.API_KEY:
            cak = credential.customer_api_key
            return ResolvedCredential(
                credential_id=credential.id,
                name=credential.name,
                created_by=credential.created_by,
                wire_type=wire_type,
                stored_type=stored_type,
                provider=credential.provider,
                server_variables=credential.server_variables,
                encrypted_secret=cak.encrypted_key if cak else None,
                location=CredentialLocation(cak.location) if cak else CredentialLocation.HEADER,
                field_name=cak.field_name if cak else "Authorization",
            )

        if wire_type == CredentialType.BASIC:
            bc = credential.basic_credential
            return ResolvedCredential(
                credential_id=credential.id,
                name=credential.name,
                created_by=credential.created_by,
                wire_type=wire_type,
                stored_type=stored_type,
                provider=credential.provider,
                server_variables=credential.server_variables,
                username=bc.username if bc else None,
                encrypted_password=bc.encrypted_password if bc else None,
            )

        if wire_type == CredentialType.OAUTH2:
            token = credential.oauth_token
            return ResolvedCredential(
                credential_id=credential.id,
                name=credential.name,
                created_by=credential.created_by,
                wire_type=wire_type,
                stored_type=stored_type,
                provider=credential.provider,
                server_variables=credential.server_variables,
                encrypted_access_token=token.encrypted_access_token if token else None,
                encrypted_refresh_token=token.encrypted_refresh_token if token else None,
                token_expires_at=token.expires_at if token else None,
                provider_account_ref=credential.provider_account_ref,
            )

        if wire_type == CredentialType.NO_AUTH:
            # No secret to resolve — the API needs no auth. inject_auth returns an
            # empty InjectionResult for this wire type. Server variables still
            # apply so region/host templating works for no-auth APIs (#603).
            return ResolvedCredential(
                credential_id=credential.id,
                name=credential.name,
                created_by=credential.created_by,
                wire_type=wire_type,
                stored_type=stored_type,
                provider=credential.provider,
                server_variables=credential.server_variables,
            )

        if wire_type == CredentialType.SIGV4:
            sig = credential.sigv4_credential
            return ResolvedCredential(
                credential_id=credential.id,
                name=credential.name,
                created_by=credential.created_by,
                wire_type=wire_type,
                stored_type=stored_type,
                provider=credential.provider,
                server_variables=credential.server_variables,
                access_key_id=sig.access_key_id if sig else None,
                encrypted_secret_access_key=sig.encrypted_secret_access_key if sig else None,
                encrypted_session_token=sig.encrypted_session_token if sig else None,
                aws_region=sig.region if sig else None,
                aws_service=sig.service if sig else None,
            )

        raise CredentialNotProvisionedError(
            credential.api_vendor,
            credential.api_name or "",
            credential.api_version or "",
        )
