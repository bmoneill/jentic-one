"""Broker auth wiring — installs token validation and binding enforcement on app state."""

from __future__ import annotations

from dataclasses import dataclass

from fastapi import FastAPI, Request

from jentic_one.broker.adapters.remote_pdp import RemotePdp
from jentic_one.broker.core.delivery_decision import (
    DecisionSigner,
    configured_decision_verifier,
    in_process_decision_keys,
)
from jentic_one.broker.core.token_validation import (
    CachedActorStatus,
    CachedTokenValidator,
    TokenValidator,
)
from jentic_one.broker.repos import (
    ActorStatusResolver,
    AgentRuleEvaluator,
    ApiKeyResolver,
    CredentialBindingResolver,
    InProcessTokenResolver,
)
from jentic_one.broker.repos.caching_credential_deriver import CachingCredentialDeriver
from jentic_one.broker.services.auth import (
    CompositeTokenValidator,
    JwtTokenValidator,
    JwtVerifier,
    TokenVerifier,
)
from jentic_one.broker.services.credentials.orchestrator import CredentialService
from jentic_one.broker.services.policy.pdp import InProcessPdp, PolicyDecisionPoint
from jentic_one.broker.services.policy.queued_authorization import (
    QueuedExecutionAuthorizer,
)
from jentic_one.shared.auth.identity import Identity
from jentic_one.shared.auth.jwt_verification import TrustedIssuerVerifier
from jentic_one.shared.broker.protocols import CredentialDeriverProtocol
from jentic_one.shared.config import BrokerConfig
from jentic_one.shared.context import Context


def build_jwt_verifier(broker: BrokerConfig) -> TokenVerifier | None:
    """Pick the JWT verifier from config: hardened JWKS > HS256 secret > disabled.

    Trusted issuers take precedence — asymmetric, rotation-aware, with
    iss/aud/nbf + strict alg allowlist. The legacy HS256 shared secret remains for
    dev/test only. Neither configured ⇒ the JWT path is off (opaque tokens only).
    """
    jwt_cfg = broker.jwt_verification
    if jwt_cfg.trusted_issuers:
        return TrustedIssuerVerifier(jwt_cfg)
    if broker.jwt_secret is not None:
        return JwtVerifier(secret=broker.jwt_secret.get_secret_value())
    return None


@dataclass(slots=True)
class BrokerCacheInvalidator:
    """In-process invalidator for broker token, actor-status, binding and rule caches (#1837).

    A cache this process does not hold is ``None``: the ``policy`` service holds
    the binding and rule caches and no token caches, a broker using that service
    the reverse.
    """

    opaque: CachedTokenValidator | None
    api_key: CachedTokenValidator | None
    actor_status: CachedActorStatus | None
    rule_evaluator: AgentRuleEvaluator | None
    credential_deriver: CachingCredentialDeriver | None

    def invalidate(
        self,
        *,
        agent_id: str | None = None,
        credential_id: str | None = None,
        rule_set_id: str | None = None,
        token: str | None = None,
        user_id: str | None = None,
    ) -> None:
        if token is not None:
            if self.opaque is not None:
                self.opaque.invalidate(token)
            if self.api_key is not None:
                self.api_key.invalidate(token)
        if user_id is not None:
            # A user has no bindings or rules of its own: only its token and
            # actor-status verdicts depend on its account status.
            if self.opaque is not None:
                self.opaque.invalidate_actor(user_id)
            if self.api_key is not None:
                self.api_key.invalidate_actor(user_id)
            if self.actor_status is not None:
                self.actor_status.invalidate_actor(user_id)
        if rule_set_id is not None and self.rule_evaluator is not None:
            self.rule_evaluator.invalidate_rule_set(rule_set_id)
        if agent_id is not None and credential_id is not None:
            if self.credential_deriver is not None:
                self.credential_deriver.invalidate_agent(agent_id)
            if self.rule_evaluator is not None:
                self.rule_evaluator.invalidate_binding(
                    agent_id=agent_id, credential_id=credential_id
                )
            return
        if agent_id is not None:
            if self.opaque is not None:
                self.opaque.invalidate_actor(agent_id)
            if self.api_key is not None:
                self.api_key.invalidate_actor(agent_id)
            if self.actor_status is not None:
                self.actor_status.invalidate_actor(agent_id)
            if self.credential_deriver is not None:
                self.credential_deriver.invalidate_agent(agent_id)
            if self.rule_evaluator is not None:
                self.rule_evaluator.invalidate_agent(agent_id)
        if credential_id is not None:
            if self.credential_deriver is not None:
                self.credential_deriver.invalidate_credential(credential_id)
            if self.rule_evaluator is not None:
                self.rule_evaluator.invalidate_credential(credential_id)


@dataclass(frozen=True, slots=True)
class PolicyComponents:
    """The policy decision point and the caches behind it, for one process."""

    pdp: InProcessPdp
    rule_evaluator: AgentRuleEvaluator
    credential_deriver: CredentialDeriverProtocol
    caching_deriver: CachingCredentialDeriver | None


def build_policy_components(ctx: Context, signer: DecisionSigner) -> PolicyComponents:
    """Build a policy decision point that signs with *signer*, with its binding and rule caches.

    Direct-binding authorization (theme-5) is the only path since Phase 6b
    deleted toolkit derivation. ``toolkit_cache_ttl_s`` keeps its legacy
    config key name (operator compatibility); it bounds the binding cache.
    The PDP shares the deriver and rule evaluator, so invalidating their
    caches invalidates what it decides from.
    """
    rule_evaluator = AgentRuleEvaluator(
        ctx.control_db,
        cache_ttl_seconds=ctx.config.broker.rule_cache_ttl_s,
        max_entries=ctx.config.broker.rule_cache_max_entries,
    )
    binding_resolver = CredentialBindingResolver(ctx.admin_db, ctx.control_db)
    credential_deriver: CredentialDeriverProtocol = binding_resolver
    caching_deriver: CachingCredentialDeriver | None = None
    binding_cache_ttl_s = ctx.config.broker.toolkit_cache_ttl_s
    if binding_cache_ttl_s > 0:
        caching_deriver = CachingCredentialDeriver(
            binding_resolver,
            cache_ttl_seconds=binding_cache_ttl_s,
            candidates_live=binding_resolver.cached_candidates_live,
        )
        credential_deriver = caching_deriver
    pdp = InProcessPdp(
        ctx,
        signer,
        credential_deriver=credential_deriver,
        agent_rule_evaluator=rule_evaluator,
    )
    return PolicyComponents(
        pdp=pdp,
        rule_evaluator=rule_evaluator,
        credential_deriver=credential_deriver,
        caching_deriver=caching_deriver,
    )


@dataclass(frozen=True, slots=True)
class TokenValidation:
    """Agent token validation and the caches behind it, for one process."""

    validator: TokenValidator
    opaque: CachedTokenValidator
    api_key: CachedTokenValidator | None
    actor_status: CachedActorStatus | None


def build_token_validation(ctx: Context) -> TokenValidation:
    """Build the validators for API keys, JWTs and opaque tokens, with their caches.

    Used by the process that authenticates agents: the broker in-process, or
    the ``policy`` service when the broker delegates to it.
    """
    resolver = InProcessTokenResolver(ctx.admin_db)
    opaque = CachedTokenValidator(
        resolver=resolver,
        cache_ttl_seconds=ctx.config.broker.resolve_cache_ttl_seconds,
    )
    api_key_resolver = ApiKeyResolver(ctx.admin_db)
    api_key_cached = CachedTokenValidator(
        resolver=api_key_resolver,
        cache_ttl_seconds=ctx.config.broker.resolve_cache_ttl_seconds,
    )
    verifier = build_jwt_verifier(ctx.config.broker)
    actor_status = (
        CachedActorStatus(
            resolver=ActorStatusResolver(ctx.admin_db),
            cache_ttl_seconds=ctx.config.broker.resolve_cache_ttl_seconds,
        )
        if verifier is not None
        else None
    )
    jwt_validator = (
        JwtTokenValidator(
            verifier=verifier,
            actor_status=actor_status,
        )
        if verifier is not None
        else None
    )
    triple = CompositeTokenValidator(
        opaque=opaque,
        api_key=api_key_cached,
        jwt=jwt_validator,
    )
    return TokenValidation(
        validator=triple, opaque=opaque, api_key=api_key_cached, actor_status=actor_status
    )


def install_broker_auth(app: FastAPI, ctx: Context) -> None:
    """Wire token validation and credential-binding enforcement onto app state."""
    policy = ctx.config.policy
    if policy.mode == "remote":
        # The decision is made by the ``policy`` service: nothing of its policy
        # data or caches lives here, and the verifier pins the service's keys.
        components = None
        remote = RemotePdp.from_config(policy)
        pdp: PolicyDecisionPoint = remote
        decision_verifier = configured_decision_verifier(policy)
        # The service authenticates agents; the broker keeps a short cache of
        # its answers, so the extra hop is not paid per call. It holds no token
        # table and no actor-status reader.
        remote_identity = CachedTokenValidator(
            resolver=remote, cache_ttl_seconds=ctx.config.broker.resolve_cache_ttl_seconds
        )
        tokens = TokenValidation(
            validator=remote_identity, opaque=remote_identity, api_key=None, actor_status=None
        )
    else:
        tokens = build_token_validation(ctx)
        signer, decision_verifier = in_process_decision_keys()
        components = build_policy_components(ctx, signer)
        pdp = components.pdp
        app.state.broker_agent_rule_evaluator = components.rule_evaluator
        app.state.broker_credential_deriver = components.credential_deriver
    app.state.broker_token_validator = tokens.validator
    app.state.broker_pdp = pdp
    app.state.broker_decision_verifier = decision_verifier
    # The one service router and worker both inject through: the same PDP, and
    # the verifier pinning its keys.
    app.state.broker_credential_service = CredentialService(
        ctx, pdp=pdp, verifier=decision_verifier
    )

    invalidator = BrokerCacheInvalidator(
        opaque=tokens.opaque,
        api_key=tokens.api_key,
        actor_status=tokens.actor_status,
        rule_evaluator=None if components is None else components.rule_evaluator,
        credential_deriver=None if components is None else components.caching_deriver,
    )
    app.state.broker_cache_invalidator = invalidator
    ctx.register_broker_cache_invalidator(invalidator)

    async def _verify_token(token: str, request: Request) -> Identity:
        return await tokens.validator.validate(token)

    app.state.verify_token = _verify_token


def build_queued_execution_authorizer(ctx: Context) -> QueuedExecutionAuthorizer:
    """Build the worker-time re-authorizer for queued executions.

    Same resolver and evaluator classes the sync execute route uses, but
    **uncached** (no caching deriver wrapper, zero rule-cache TTL): a queued job
    is re-checked against the authorization state at the moment it runs, not a
    verdict cached around the time it was enqueued. The cost is a handful of
    reads per async job, which is negligible next to the upstream call.
    """
    return QueuedExecutionAuthorizer(
        ctx,
        actor_status=ActorStatusResolver(ctx.admin_db),
        credential_deriver=CredentialBindingResolver(ctx.admin_db, ctx.control_db),
        agent_rule_evaluator=AgentRuleEvaluator(ctx.control_db, cache_ttl_seconds=0),
    )


def build_worker_actor_status(ctx: Context) -> ActorStatusResolver:
    """Build the live actor-status read the worker builds its injection identity from.

    Uncached, like the authorizer: it is read right before a queued job's
    credential is resolved, so a disable that commits during the job's
    re-authorization still stops it.
    """
    return ActorStatusResolver(ctx.admin_db)
