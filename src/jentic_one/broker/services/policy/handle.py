"""A selected credential's metadata: the PDP's view of a credential, never its secret."""

from __future__ import annotations

from collections.abc import Awaitable, Callable

from pydantic import BaseModel

from jentic_one.shared.models.credentials import CredentialType, StoredCredentialType

# Execution authorization supplies this hook to remove policy-denied candidates
# only after every credential-side applicability check has run. An empty result
# retains the deterministic first candidate so the caller can render its normal
# fail-closed policy denial; it never makes that candidate executable.
CredentialCandidateFilter = Callable[[list[str]], Awaitable[list[str]]]


class CredentialHandle(BaseModel):
    """A selected credential's metadata: which row, never its secret material.

    This is what policy evaluation sees and what a decision names. The
    delivery side turns it into a ``ResolvedCredential`` with
    ``CredentialResolver.load``, which re-reads the row by id rather than
    trusting anything here beyond the id.
    """

    credential_id: str
    # Human-readable credential name from the stored row (`Credential.name`).
    # Carried alongside ``credential_id`` so ``InjectedAuth`` can attribute the
    # material back to the stored credential without a second DB round-trip
    # (#740). Always populated by the resolver; never a secret.
    name: str
    # Owner of the stored credential (`Credential.created_by`). Credential use
    # and health events name it as their subject so the owner sees another
    # actor's use of the credential under owner-scoped event reads.
    created_by: str | None = None
    wire_type: CredentialType
    stored_type: StoredCredentialType
    provider: str
    api_vendor: str | None = None
    api_name: str | None = None
    api_version: str | None = None
    scope_is_wildcard: bool = False
    server_variables: dict[str, str] | None = None
