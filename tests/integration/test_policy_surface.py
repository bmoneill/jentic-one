"""The ``policy`` surface as ``JENTIC__APPS=policy`` builds it, against real databases.

The process is the internal decision API and nothing else: it authenticates the
broker with the internal token, decides from the same data the in-process PDP
reads, and never builds the encryption backend that opens credential material.
"""

from __future__ import annotations

import httpx
import pytest
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat
from pydantic import SecretStr

from jentic_one.broker.adapters.remote_pdp import RemotePdp
from jentic_one.broker.core.errors import BrokerError
from jentic_one.composition import build_app, build_context
from jentic_one.shared.auth.identity import Identity
from jentic_one.shared.config import AppConfig, PolicyConfig, SigningKeyConfig
from jentic_one.shared.models import ActorType
from jentic_one.shared.schemas import APIReference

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

            # No token, wrong token: nothing is decided.
            body = {"identity": {"sub": "agnt_x"}}
            assert (
                await client.post("/internal/v1/decisions/execution", json=body)
            ).status_code == 401
            wrong = {"Authorization": "Bearer nope"}
            assert (
                await client.post("/internal/v1/decisions/delivery", json=body, headers=wrong)
            ).status_code == 401

            # With the token, an agent with no bindings is a decided denial (an
            # outcome), read from the real admin and control databases.
            remote = RemotePdp(
                httpx.AsyncClient(
                    transport=transport,
                    base_url="http://policy",
                    headers={"Authorization": f"Bearer {_TOKEN}"},
                ),
                timeout_s=5,
            )
            with pytest.raises(BrokerError) as denied:
                await remote.authorize_execution(
                    identity=Identity(sub="agnt_nobody", actor_type=ActorType.AGENT),
                    api=APIReference(vendor="nowhere.example", name="none", version="1"),
                    operation_id=None,
                    method="GET",
                    path="/x",
                    instance="/x",
                )
            assert denied.value.type != "policy_unavailable"
            assert type(denied.value).__name__ in {
                "CredentialNotProvisionedError",
                "ActionDeniedError",
            }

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
