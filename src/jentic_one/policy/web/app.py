"""Policy service application factory — standalone (separate-service) only.

The ``policy`` surface is the remote policy decision point: it derives what an
agent may do, selects the credential, applies the rules and signs the decision
that lets the broker release it. It serves only the internal decision API
(``/internal/v1/decisions/*``, authenticated by the internal token) and the
liveness and readiness probes, so the process itself is the internal listener: it has no
route from agents and no path to any upstream. Like the broker it never
combines with other surfaces (``__main__`` guards against it).
"""

from __future__ import annotations

from fastapi import APIRouter, FastAPI

from jentic_one.broker.core.delivery_decision import configured_decision_signer
from jentic_one.broker.core.setup import (
    BrokerCacheInvalidator,
    build_policy_components,
    build_queued_execution_authorizer,
    build_token_validation,
    build_worker_actor_status,
)
from jentic_one.broker.repos.job_repo import RunningJobs
from jentic_one.broker.web.errors import install_broker_error_handlers
from jentic_one.policy.web.routers import decisions, ready
from jentic_one.shared.context import Context
from jentic_one.shared.web.app_factory import create_surface_app
from jentic_one.shared.web.container import AppContainer
from jentic_one.shared.web.health import make_health_router


def _routers() -> list[tuple[APIRouter, str, list[str]]]:
    return [
        (make_health_router("policy"), "", ["policy"]),
        (ready.router, "", ["policy"]),
        (decisions.router, "", ["policy"]),
    ]


def max_decision_body_bytes(ctx: Context) -> int:
    """The largest body a decision request may carry.

    A hold's sealed payload holds the request the agent sent, encoded and
    encrypted: well under three times the broker's largest request cap, with
    room for headers and the rest of the envelope.
    """
    upstream = ctx.config.broker.resilience.upstream
    largest = max([upstream.max_request_bytes, *upstream.max_request_bytes_by_type.values()])
    return largest * 3 + 256 * 1024


def create_app(ctx: Context, container: AppContainer | None = None) -> FastAPI:
    """Create the policy FastAPI application for standalone deployment."""
    app = create_surface_app(
        ctx,
        title="jentic-one-policy",
        routers=_routers(),
        enabled_apps={"policy"},
        container=container,
        include_instance_router=False,
    )
    # The same decision point the broker runs in-process, signing with the
    # configured key; the broker's verifier pins the public half.
    components = build_policy_components(ctx, configured_decision_signer(ctx.config.policy))
    app.state.policy_pdp = components.pdp
    # The service authenticates agents itself: the broker sends bearers, not
    # identities, so it needs no token tables.
    tokens = build_token_validation(ctx)
    app.state.policy_token_validator = tokens.validator
    app.state.policy_internal_token = ctx.config.policy.internal_token
    app.state.policy_max_body_bytes = max_decision_body_bytes(ctx)
    # What the broker's worker asks when it runs a queued job: the same
    # (uncached) re-authorization and live actor read it would make in-process.
    app.state.policy_queued_authorizer = build_queued_execution_authorizer(ctx)
    app.state.policy_actor_status = build_worker_actor_status(ctx)
    app.state.policy_running_jobs = RunningJobs(ctx.admin_db)
    invalidator = BrokerCacheInvalidator(
        opaque=tokens.opaque,
        api_key=tokens.api_key,
        actor_status=tokens.actor_status,
        rule_evaluator=components.rule_evaluator,
        credential_deriver=components.caching_deriver,
    )
    app.state.policy_cache_invalidator = invalidator
    ctx.register_broker_cache_invalidator(invalidator)
    install_broker_error_handlers(app)
    return app
