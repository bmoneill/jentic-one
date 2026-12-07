"""The ``policy`` surface as ``JENTIC__APPS=policy`` builds it, against real databases.

The process is the internal decision API and nothing else: it authenticates the
broker with the internal token, decides from the same data the in-process PDP
reads, and never builds the encryption backend that opens credential material.
"""

from __future__ import annotations

import httpx
import pytest
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
    PublicFormat,
)
from fastapi import FastAPI
from pydantic import SecretStr

from jentic_one.broker.adapters.remote_pdp import RemotePdp
from jentic_one.broker.core.errors import AgentAuthenticationFailedError
from jentic_one.broker.core.setup import install_broker_auth
from jentic_one.broker.core.token_validation import CachedTokenValidator
from jentic_one.composition import build_app, build_context
from jentic_one.shared.auth.identity import Identity
from jentic_one.shared.config import (
    AppConfig,
    DecisionVerificationKeyConfig,
    PolicyConfig,
    SigningKeyConfig,
)
from jentic_one.shared.models import ActorType
from jentic_one.shared.schemas import APIReference
from tests.harness.postgres import ROLES

pytestmark = pytest.mark.integration

_TOKEN = "internal-token"  # pragma: allowlist secret


def _policy_config(base: AppConfig) -> AppConfig:
    pem = (
        ec.generate_private_key(ec.SECP256R1())
        .private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption())
        .decode()
    )
    return base.model_copy(
        update={
            "apps": ["policy"],
            "policy": PolicyConfig(
                internal_token=SecretStr(_TOKEN),
                decision_signing=[SigningKeyConfig(kid="k1", private_key_pem=SecretStr(pem))],
            ),
        }
    )


async def test_the_policy_surface_decides_over_its_internal_api(
    integration_config: AppConfig,
) -> None:
    config = _policy_config(integration_config)
    ctx = build_context(config, ["policy"])
    app = build_app(ctx, ["policy"])

    async with app.router.lifespan_context(app):
        transport = httpx.ASGITransport(app=app, raise_app_exceptions=False)
        async with httpx.AsyncClient(transport=transport, base_url="http://policy") as client:
            assert (await client.get("/health")).json()["surface"] == "policy"
            # Ready means it can read the data it decides from, with no token needed.
            ready = await client.get("/ready")
            assert (ready.status_code, ready.json()) == (200, {"status": "ready"})

            # No token, wrong token: nothing is decided.
            body = {"identity": {"sub": "agnt_x"}}
            assert (
                await client.post("/internal/v1/decisions/execution", json=body)
            ).status_code == 401
            wrong = {"Authorization": "Bearer nope"}
            assert (
                await client.post("/internal/v1/decisions/delivery", json=body, headers=wrong)
            ).status_code == 401

            # With the token the service answers, from the real admin databases.
            remote = RemotePdp(
                httpx.AsyncClient(
                    transport=transport,
                    base_url="http://policy",
                    headers={"Authorization": f"Bearer {_TOKEN}"},
                ),
                timeout_s=5,
            )
            # The service authenticates agents itself: a key it does not know
            # is a decided rejection (an outcome), not an outage...
            assert await remote.resolve_access_token("jak_not-a-key") is None
            assert (
                await client.post("/internal/v1/identity", json={"credential": "jak_x"})
            ).status_code == 401
            # ...and a decision asked for with no bearer, or one that does not
            # authenticate, is refused as unauthenticated, whoever the broker says it is.
            for claimed in (
                Identity(sub="agnt_nobody", actor_type=ActorType.AGENT),
                Identity(
                    sub="agnt_nobody",
                    actor_type=ActorType.AGENT,
                    presented_credential=SecretStr("jak_not-a-key"),
                ),
            ):
                with pytest.raises(AgentAuthenticationFailedError):
                    await remote.authorize_execution(
                        identity=claimed,
                        api=APIReference(vendor="nowhere.example", name="none", version="1"),
                        operation_id=None,
                        method="GET",
                        path="/x",
                        instance="/x",
                    )

        # The policy process never builds the backend that opens credential material.
        with pytest.raises(RuntimeError, match="start_encryption"):
            _ = ctx.encryption


async def test_the_policy_surface_never_runs_beside_another(
    integration_config: AppConfig,
) -> None:
    config = _policy_config(integration_config)
    ctx = build_context(config, ["policy", "admin"])
    with pytest.raises(RuntimeError, match="sole surface"):
        build_app(ctx, ["policy", "admin"])


async def test_a_broker_using_the_policy_service_holds_no_token_validators_of_its_own(
    integration_config: AppConfig,
) -> None:
    """In remote mode the broker's validator asks the service, caches its answers,
    and neither the validators nor the actor-status reader of the in-process broker exist."""
    pem = (
        ec.generate_private_key(ec.SECP256R1())
        .public_key()
        .public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo)
        .decode()
    )
    config = integration_config.model_copy(
        update={
            "apps": ["broker"],
            "policy": PolicyConfig(
                mode="remote",
                url="http://policy.invalid:8080",
                internal_token=SecretStr(_TOKEN),
                decision_verification=[DecisionVerificationKeyConfig(kid="k1", spki_pem=pem)],
            ),
        }
    )
    ctx = build_context(config, ["broker"])
    app = FastAPI()
    install_broker_auth(app, ctx)

    validator = app.state.broker_token_validator
    assert isinstance(validator, CachedTokenValidator)
    assert isinstance(validator.resolver, RemotePdp)
    invalidator = app.state.broker_cache_invalidator
    assert invalidator.api_key is None
    assert invalidator.actor_status is None
    assert invalidator.opaque is validator


async def test_the_policy_surface_is_not_ready_when_it_cannot_read_its_data(
    integration_config: AppConfig,
) -> None:
    """Started as a role that may not read the agents table (the broker's), it is alive
    but not ready, and says which database it cannot read."""
    if integration_config.databases.admin.backend != "postgres":
        pytest.skip("database roles exist only on Postgres")
    config = _policy_config(integration_config)
    databases = config.databases.model_copy(
        update={
            name: getattr(config.databases, name).model_copy(
                update={"user": "broker_user", "password": SecretStr(ROLES["broker_user"])}
            )
            for name in ("registry", "admin", "control")
        }
    )
    ctx = build_context(config.model_copy(update={"databases": databases}), ["policy"])
    app = build_app(ctx, ["policy"])

    async with app.router.lifespan_context(app):
        transport = httpx.ASGITransport(app=app, raise_app_exceptions=False)
        async with httpx.AsyncClient(transport=transport, base_url="http://policy") as client:
            ready = await client.get("/ready")

            assert (ready.status_code, ready.json()) == (
                503,
                {"status": "unready", "reason": "admin_database"},
            )
            # Alive, though: liveness never depends on the databases.
            assert (await client.get("/health")).status_code == 200
