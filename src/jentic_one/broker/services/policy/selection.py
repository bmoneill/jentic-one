"""Credential selection for the policy decision point: which credential, never its secret.

Selection reads credential header rows only (``CredentialRepository`` loads
no material here) and returns a :class:`CredentialHandle`. Loading the
material of the credential a decision names is delivery's job
(``broker/services/credentials/resolver.py``), so a PDP that only imports this
module cannot read a secret.
"""

from __future__ import annotations

from collections.abc import Collection, Mapping, Sequence

from jentic_one.broker.services.credentials.errors import (
    AmbiguousCredentialError,
    CredentialCandidate,
    CredentialIdNotFoundError,
    CredentialNameNotFoundError,
    CredentialNotProvisionedError,
    CredentialServerVariableMismatchError,
)
from jentic_one.broker.services.policy.handle import CredentialCandidateFilter, CredentialHandle
from jentic_one.control.core.schema.credentials import Credential
from jentic_one.control.repos import CredentialRepository
from jentic_one.control.services.credentials.mapping import to_wire
from jentic_one.shared.auth.actor_status import read_user_status
from jentic_one.shared.context import Context
from jentic_one.shared.models.api_identity import (
    CredentialScope,
    canonical_credential_scope,
    credential_covers,
    credential_specificity,
)
from jentic_one.shared.models.credentials import StoredCredentialType
from jentic_one.shared.schemas import APIReference
from jentic_one.shared.url import server_variables_compatible


def scope_fields(credential: Credential) -> dict[str, object]:
    """The API scope a credential row covers, as :class:`CredentialHandle` fields."""
    return {
        "api_vendor": credential.api_vendor,
        "api_name": credential.api_name,
        "api_version": credential.api_version,
        "scope_is_wildcard": credential.api_name is None or credential.api_version is None,
    }


class CredentialSelector:
    """Selects a credential for an API tuple from the control DB, reading no secret."""

    def __init__(
        self,
        ctx: Context,
        *,
        candidate_scopes_out: dict[str, CredentialScope] | None = None,
    ) -> None:
        self._ctx = ctx
        self._candidate_scopes_out = candidate_scopes_out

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
        """Select a single active credential for the API tuple, reading no secret.

        Arguments and errors are :meth:`select_row`'s.
        """
        credential = await self.select_row(
            api=api,
            caller=caller,
            credential_name=credential_name,
            credential_id=credential_id,
            allowed_credential_ids=allowed_credential_ids,
            request_server_variables=request_server_variables,
            server_variables_unresolved=server_variables_unresolved,
            candidate_filter=candidate_filter,
        )
        return self._to_handle(credential)

    async def select_row(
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
    ) -> Credential:
        """Select a single active credential's header row for the API tuple.

        Args:
            api: API vendor/name/version tuple to resolve credentials for.
            caller: Identity of the requesting party — reserved for future ACL/audit-logging.
            credential_name: Optional human-readable name to disambiguate multiple matches.
            credential_id: Optional exact credential id — the authoritative
                disambiguation signal (``Jentic-Credential-Id``); applied before
                the name filter and specificity narrowing.
            allowed_credential_ids: When not ``None``, the **injection boundary**
                (theme-5 Q-02): only these credential ids may resolve, filtered
                *before* coverage matching. ``None`` means "no binding filter"
                — only queued async payloads from before the boundary existed
                omit the key; every live path passes the bound ids.
                An **empty** collection is a real, deny-all filter — the caller
                is bound to nothing — never a wildcard.
            request_server_variables: The concrete server-variable values of
                the request URL (from discovery). A credential whose stored
                ``server_variables`` give a different value for one of them does
                not cover the request — e.g. a ``region=us`` credential is never
                a match for an ``/eu/…`` URL.
            server_variables_unresolved: Discovery could not determine the
                request URL's server-variable values; a credential scoped by
                ``server_variables`` is then never a match (fail closed).
            candidate_filter: Optional policy filter applied to same-specificity
                candidates after all credential-side applicability checks. It is
                bypassed for an explicit ``credential_id``. An empty result keeps
                the first candidate for the caller's fail-closed denial path.

        Raises CredentialNotProvisionedError if no match.
        Raises CredentialServerVariableMismatchError when the only credentials
            covering the API were ruled out on their ``server_variables``.
        Raises AmbiguousCredentialError if >1 match and no credential_name given.
        Raises CredentialNameNotFoundError if credential_name doesn't match any candidate.
        Raises CredentialIdNotFoundError if credential_id doesn't match any candidate.

        Resolution order: restrict to ``allowed_credential_ids`` (pre-coverage),
        filter to credentials whose stored scope *covers* the API, then apply
        ``credential_id`` (strongest signal — an explicit id is exact), then —
        if a ``credential_name`` is given — restrict to that name across **all**
        covering credentials (an explicit name can select a
        covering-but-less-specific credential), and only then apply
        most-specific-wins to break ties.
        """
        # Read-only: the header query and the winner's material query need no
        # shared snapshot. Separate read sessions keep no control-DB connection
        # checked out while the candidate filter performs its own database work.
        async with self._ctx.control_db.read_session() as session:
            candidates = await CredentialRepository.list_by_vendor(session, api.vendor)

        # Injection boundary (Q-02): an unbound credential must never be
        # considered, even if it covers the API. Applied before coverage
        # matching so nothing downstream (name filter, specificity, the
        # ambiguity 409 candidate list) can ever surface an unbound row.
        if allowed_credential_ids is not None:
            allowed = set(allowed_credential_ids)
            candidates = [c for c in candidates if c.id in allowed]

        inactive_creators = await self._inactive_user_creators(candidates)

        # Coverage + specificity via the shared seam. A credential's stored
        # scope (canonicalized here so legacy '' / non-slug rows compare on
        # the same footing) covers the concrete operation when each axis is
        # either unscoped (NULL → wildcard) or equal. Precompute (cred, scope)
        # once so the scope isn't recomputed per predicate below.
        covering: list[tuple[Credential, CredentialScope]] = []
        # Credentials that cover this API and failed *only* on their
        # server-variable scope. They already passed the injection boundary
        # and coverage, so they are the caller's own bound credentials —
        # the fact that separates "scoped elsewhere" from "none at all".
        scope_mismatched: list[Credential] = []
        for c in candidates:
            if not c.active or (c.created_by is not None and c.created_by in inactive_creators):
                continue
            scope = canonical_credential_scope(
                vendor=c.api_vendor, name=c.api_name, version=c.api_version
            )
            if not credential_covers(scope, vendor=api.vendor, name=api.name, version=api.version):
                continue
            if not server_variables_compatible(
                c.server_variables,
                request_server_variables,
                unresolved=server_variables_unresolved,
            ):
                scope_mismatched.append(c)
                continue
            covering.append((c, scope))

        if not covering:
            if scope_mismatched:
                requested = dict(request_server_variables or {})
                raise CredentialServerVariableMismatchError(
                    api.vendor,
                    api.name,
                    api.version,
                    requested=requested,
                    conflicting=sorted(
                        {
                            name
                            for c in scope_mismatched
                            for name, scoped in (c.server_variables or {}).items()
                            # Only a name the request resolves to a
                            # *different* value disagrees. A variable the
                            # request does not resolve imposes no
                            # constraint, and one that agrees is not why
                            # the candidate was ruled out — naming either
                            # sends an operator to the wrong variable.
                            # When the URL resolves nothing, every scoped
                            # name is in play, so all are named.
                            if server_variables_unresolved
                            or (name in requested and requested[name] != scoped)
                        }
                    ),
                    candidates=[self._to_candidate(c, scoped=True) for c in scope_mismatched],
                    unresolved=server_variables_unresolved,
                )
            raise CredentialNotProvisionedError(api.vendor, api.name, api.version)

        # An explicit credential_id is exact — the authoritative tie-breaker
        # (Jentic-Credential-Id). Applied first: an id names one row, so no
        # later filter can meaningfully narrow further; a name/specificity
        # pass after an id match would only manufacture spurious errors.
        if credential_id is not None:
            by_id = [(c, s) for (c, s) in covering if c.id == credential_id]
            if not by_id:
                raise CredentialIdNotFoundError(
                    api.vendor,
                    api.name,
                    api.version,
                    credential_id,
                    [self._to_candidate(c) for (c, _) in covering],
                )
            covering = by_id

        # An explicit credential_name is the strongest *name-side* signal
        # (only an exact id beats it), so it searches *all* covering
        # credentials — including a
        # covering-but-less-specific one (e.g. the vendor-wide credential
        # while a pin also exists). Applying it before specificity narrowing
        # means naming that credential resolves it instead of a spurious
        # CredentialNameNotFoundError.
        if credential_name is not None:
            named = [(c, s) for (c, s) in covering if c.name == credential_name]
            if not named:
                raise CredentialNameNotFoundError(
                    api.vendor,
                    api.name,
                    api.version,
                    credential_name,
                    [self._to_candidate(c) for (c, _) in covering],
                )
            covering = named

        # Among the remaining covering credentials, most-specific-wins: a
        # vendor.name.version pin beats a vendor.name which beats a bare
        # vendor wildcard, so a vendor-wide credential coexisting with a pin
        # doesn't force a spurious 409.
        best = max(credential_specificity(s) for (_, s) in covering)
        matched_pairs = [(c, s) for (c, s) in covering if credential_specificity(s) == best]
        matches = [c for (c, _) in matched_pairs]
        if self._candidate_scopes_out is not None:
            for c, s in matched_pairs:
                self._candidate_scopes_out[c.id] = s

        if candidate_filter is not None and credential_id is None and len(matches) > 1:
            viable_ids = set(await candidate_filter([c.id for c in matches]))
            viable_matches = [c for c in matches if c.id in viable_ids]
            matches = viable_matches or matches[:1]

        if len(matches) > 1:
            raise AmbiguousCredentialError(
                api.vendor,
                api.name,
                api.version,
                len(matches),
                candidates=[self._to_candidate(c) for c in matches],
            )

        return matches[0]

    @staticmethod
    def _to_handle(credential: Credential) -> CredentialHandle:
        """The selected row's metadata, read from its header alone."""
        stored_type = StoredCredentialType(credential.type)
        return CredentialHandle(
            credential_id=credential.id,
            name=credential.name,
            created_by=credential.created_by,
            wire_type=to_wire(stored_type),
            stored_type=stored_type,
            provider=credential.provider,
            server_variables=credential.server_variables,
        ).model_copy(update=scope_fields(credential))

    async def _inactive_user_creators(self, candidates: Sequence[Credential]) -> set[str]:
        """Return ``usr_*`` creator ids whose admin-DB user row is disabled or deleted."""
        if self._ctx.is_db_allowed("admin") is not True:
            return set()
        user_creators = sorted(
            {
                c.created_by
                for c in candidates
                if c.active and c.created_by and c.created_by.startswith("usr_")
            }
        )
        if not user_creators:
            return set()
        inactive: set[str] = set()
        for user_id in user_creators:
            status = await read_user_status(self._ctx.admin_db, user_id)
            if status is not None and not status.accepts_credentials:
                inactive.add(user_id)
        return inactive

    @staticmethod
    def _to_candidate(credential: Credential, *, scoped: bool = False) -> CredentialCandidate:
        """Build a distinguishable ambiguity candidate (issue #643).

        ``last4`` is the tail of the non-secret credential id — never the secret
        — so two same-named credentials render distinctly in the 409 body.
        ``scoped`` adds the credential's ``server_variables``, for a body whose
        whole point is which scope the candidate carries.
        """
        return CredentialCandidate(
            id=credential.id,
            name=credential.name,
            last4=credential.id[-4:],
            created_at=credential.created_at,
            server_variables=dict(credential.server_variables or {}) if scoped else None,
        )
