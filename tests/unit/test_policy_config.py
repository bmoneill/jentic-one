"""``policy.mode: remote`` and the ``policy`` surface need Postgres and their trust material."""

from __future__ import annotations

from typing import Any

import pytest
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
    PublicFormat,
)
from pydantic import ValidationError

from jentic_one.shared.config import AppConfig

_KEY = ec.generate_private_key(ec.SECP256R1())
_PRIVATE = _KEY.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()).decode()
_PUBLIC = _KEY.public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo).decode()

_REMOTE_BROKER: dict[str, Any] = {
    "mode": "remote",
    "url": "http://policy:8080",
    "internal_token": "internal-token",
    "decision_verification": [{"kid": "k1", "spki_pem": _PUBLIC}],
}
_POLICY_SERVICE: dict[str, Any] = {
    "internal_token": "internal-token",
    "decision_signing": [{"kid": "k1", "private_key_pem": _PRIVATE}],
}


def _sqlite(config: dict[str, Any], *databases: str) -> dict[str, Any]:
    for name in databases:
        config["databases"][name] = {"backend": "sqlite", "path": ":memory:"}
    return config


def test_a_remote_broker_and_a_policy_service_load_on_postgres(
    sample_config_dict: dict[str, Any],
) -> None:
    AppConfig.model_validate({**sample_config_dict, "apps": ["broker"], "policy": _REMOTE_BROKER})
    AppConfig.model_validate({**sample_config_dict, "apps": ["policy"], "policy": _POLICY_SERVICE})


@pytest.mark.parametrize("database", ["registry", "admin", "control"])
@pytest.mark.parametrize(
    ("apps", "policy"),
    [(["broker"], _REMOTE_BROKER), (["policy"], _POLICY_SERVICE)],
    ids=["remote-broker", "policy-service"],
)
def test_the_policy_service_is_refused_on_sqlite(
    sample_config_dict: dict[str, Any], apps: list[str], policy: dict[str, Any], database: str
) -> None:
    config = _sqlite({**sample_config_dict, "apps": apps, "policy": policy}, database)

    with pytest.raises(ValidationError, match="policy service needs PostgreSQL"):
        AppConfig.model_validate(config)


def test_an_in_process_broker_still_runs_on_sqlite(sample_config_dict: dict[str, Any]) -> None:
    config = _sqlite({**sample_config_dict, "apps": ["broker"]}, "registry", "admin", "control")

    AppConfig.model_validate(config)
