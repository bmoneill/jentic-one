"""The broker's coarse per-network limit, spent before a caller is authenticated.

A flood of invalid bearers is refused by the identity check only after each one
has been checked, which with a remote policy service costs a call to it. The
limit sits in front of that check, keyed on the client network and nothing the
caller chooses.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from fastapi import APIRouter, FastAPI, Request, Response
from fastapi.testclient import TestClient
from jentic.problem_details import ProblemDetailException, problem_detail_exception_handler

from jentic_one.broker.web.deps import RequireExecuteAccess
from jentic_one.broker.web.errors import install_broker_error_handlers
from jentic_one.shared.auth.errors import TokenValidationError
from jentic_one.shared.auth.identity import Identity
from jentic_one.shared.auth.permission_catalog import BROKER_EXECUTE_PERMISSION as _EXECUTE
from jentic_one.shared.config.egress import ClientNetworkRateLimitConfig, RateLimitConfig
from jentic_one.shared.models import ActorType
from jentic_one.shared.resilience import RateLimiter
from jentic_one.shared.state import MemoryStateBackend


class _CountingValidator:
    """The identity check, counting how often it is asked and refusing every bearer."""

    def __init__(self) -> None:
        self.calls = 0

    async def validate(self, token: str) -> Identity:
        self.calls += 1
        if token != "good":  # pragma: allowlist secret
            raise TokenValidationError("unknown bearer")
        return Identity(
            sub="agnt_1",
            actor_type=ActorType.AGENT,
            permissions=[_EXECUTE],
            expires_at=datetime.now(UTC) + timedelta(hours=1),
            active=True,
        )


def _client(
    *, burst: int, trusted_proxies: list[str] | None = None, enabled: bool = True
) -> tuple[TestClient, _CountingValidator]:
    router = APIRouter()

    @router.post("/execute")
    async def execute(request: Request, _identity: RequireExecuteAccess) -> Response:
        return Response(content="ok")

    app = FastAPI()
    app.add_exception_handler(ProblemDetailException, problem_detail_exception_handler)  # type: ignore[arg-type]
    install_broker_error_handlers(app)
    app.include_router(router)
    validator = _CountingValidator()
    config = ClientNetworkRateLimitConfig(trusted_proxies=trusted_proxies or [])
    app.state.broker_token_validator = validator
    app.state.broker_rate_limiter = None
    app.state.broker_client_rate_limiter = (
        RateLimiter(MemoryStateBackend(), default_rpm=60, burst=burst, namespace="client_network")
        if enabled
        else None
    )
    app.state.broker_client_trusted_proxies = config.trusted_networks
    # The test client's socket address is a name, not an IP; a trusted proxy
    # entry has to match an address, so pin one.
    return TestClient(app, client=("203.0.113.9", 50000)), validator


def _post(client: TestClient, token: str = "bad", **headers: str) -> Any:
    return client.post("/execute", headers={"Authorization": f"Bearer {token}", **headers})


def test_a_network_over_its_limit_is_refused_before_its_bearer_is_checked() -> None:
    client, validator = _client(burst=3)

    statuses = [_post(client).status_code for _ in range(6)]

    assert statuses == [401, 401, 401, 429, 429, 429]
    assert validator.calls == 3
    refused = _post(client)
    assert refused.status_code == 429
    assert refused.json()["type"] == "rate_limit_exceeded"
    assert int(refused.headers["retry-after"]) >= 1


def test_a_valid_caller_on_a_flooded_network_is_refused_too() -> None:
    """The limit is on the network, not on whether the bearer is good: that is the
    point of spending it before the check, and why it is generous by default."""
    client, _ = _client(burst=2)
    _post(client)
    _post(client)

    assert _post(client, token="good").status_code == 429


def test_a_request_without_a_credential_spends_nothing() -> None:
    client, validator = _client(burst=1)

    assert client.post("/execute").status_code == 401
    assert client.post("/execute").status_code == 401

    assert _post(client, token="good").status_code == 200
    assert validator.calls == 1


def test_a_forwarded_for_header_names_the_client_only_behind_a_trusted_proxy() -> None:
    untrusted, _ = _client(burst=1)
    for forwarded in ("198.51.100.1", "198.51.100.2", "198.51.100.3"):
        status = _post(untrusted, **{"X-Forwarded-For": forwarded}).status_code
    # Not trusted: every request is the socket address, so rotating the header
    # buys no new bucket.
    assert status == 429

    trusted, _ = _client(burst=1, trusted_proxies=["203.0.113.0/24"])
    statuses = [
        _post(trusted, **{"X-Forwarded-For": forwarded}).status_code
        for forwarded in ("198.51.100.1", "198.51.100.2", "198.51.100.1")
    ]
    assert statuses == [401, 401, 429]


def test_off_means_no_limit() -> None:
    client, validator = _client(burst=1, enabled=False)

    assert [_post(client).status_code for _ in range(5)] == [401] * 5
    assert validator.calls == 5


@pytest.mark.parametrize(
    ("enabled", "caller_limit", "remote", "expected"),
    [
        (None, True, True, True),
        (None, True, False, False),
        (None, False, True, False),
        (True, False, False, True),
        (False, True, True, False),
    ],
)
def test_it_is_on_by_default_only_when_the_policy_service_is_remote(
    enabled: bool | None, caller_limit: bool, remote: bool, expected: bool
) -> None:
    config = ClientNetworkRateLimitConfig(enabled=enabled)

    assert config.active(caller_limit_enabled=caller_limit, policy_is_remote=remote) is expected


def test_the_defaults_are_a_flood_ceiling_not_a_quota() -> None:
    config = RateLimitConfig().client_network

    assert config.enabled is None
    assert (config.rpm, config.burst) == (3000, 600)
    with pytest.raises(ValueError, match=r"client_network\.trusted_proxies"):
        ClientNetworkRateLimitConfig(trusted_proxies=["not-an-address"])
