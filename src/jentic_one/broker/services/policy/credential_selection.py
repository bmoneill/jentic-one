"""Select the credential a call would use, as the policy decision point does.

Reads credential metadata only and renders a failure in the broker taxonomy.
Nothing here loads, refreshes or decrypts a secret: that is delivery's job
once a decision releases the credential this returns.
"""

from __future__ import annotations

from collections.abc import Collection, Mapping

from jentic_one.broker.services.policy.failures import CredentialFailureMapper
from jentic_one.broker.services.policy.handle import CredentialCandidateFilter, CredentialHandle
from jentic_one.broker.services.policy.selection import CredentialSelector
from jentic_one.shared.auth.identity import Identity
from jentic_one.shared.broker.protocols import ConnectableRegistrationSourceProtocol
from jentic_one.shared.context import Context
from jentic_one.shared.models.api_identity import CredentialScope
from jentic_one.shared.schemas import APIReference


async def select_credential(
    ctx: Context,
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
    candidate_scopes_out: dict[str, CredentialScope] | None = None,
    connect_registrations: ConnectableRegistrationSourceProtocol | None = None,
) -> CredentialHandle | None:
    """Credential selection only: no secret material, refresh, decrypt or audit.

    The direct-binding path must know *which* credential was selected before
    permission rules can be evaluated (rules are keyed on the
    ``(agent, credential)`` binding), and enforcement must happen before any
    secret is touched or a ``CREDENTIAL_ACCESSED`` event fires. Returns the
    selected credential's metadata, or ``None`` when the API tuple has no
    vendor (no credential path).

    ``method`` / ``path`` are the request's, for the 424 directive's
    ``suggested_rules``. ``candidate_filter`` narrows policy-applicable ties
    after credential-side applicability and specificity checks; an explicit
    ``credential_id`` bypasses it. ``candidate_scopes_out`` collects the scope
    of every covering candidate.
    """
    if not api_vendor:
        return None
    api = APIReference(vendor=api_vendor, name=api_name or "", version=api_version or "")
    selector = CredentialSelector(ctx, candidate_scopes_out=candidate_scopes_out)
    return await CredentialFailureMapper(ctx, connect_registrations=connect_registrations).run(
        api,
        identity,
        lambda: selector.select(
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
