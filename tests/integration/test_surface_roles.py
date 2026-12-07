"""What the policy and broker database roles can and cannot touch (Postgres).

This is the evidence for the split's two properties. ``policy_user`` (the
policy service) reads no table that holds credential material. ``broker_user``
(the broker) reads no policy: no rules, no bindings, no token tables. The
grants are ``docker/local-setup/surface-grants.sql``.

Every table in the three schemas is checked against an explicit expectation, so
a table added later is closed to both roles until someone grants it here.
"""

from __future__ import annotations

from collections.abc import AsyncIterator

import pytest
from pydantic import SecretStr
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import AsyncEngine, create_async_engine

from jentic_one.shared.config import AppConfig
from jentic_one.shared.db.session import get_database_url
from tests.harness.postgres import ROLES, superuser_config
from tests.integration.roles import ensure_grants

pytestmark = pytest.mark.integration


@pytest.fixture(autouse=True)
async def _granted(integration_config: AppConfig) -> None:
    await ensure_grants(integration_config)


_INSUFFICIENT_PRIVILEGE = "42501"

#: Tables whose rows hold a secret: stored keys, passwords, tokens, client secrets.
_SECRET_TABLES = frozenset(
    {
        "control.customer_api_keys",
        "control.basic_credentials",
        "control.oauth_tokens",
        "control.oauth_client_credentials",
        "control.device_authorization_credentials",
        "control.sigv4_credentials",
        "control.token_value_credentials",
        "control.authorization_code_app_registration_details",
        "admin.user_secrets",
    }
)

#: The tables each role may SELECT, whole. Everything else is closed to it,
#: except the columns listed in ``_COLUMN_READS``.
_POLICY_READS = frozenset(
    {
        "admin.access_tokens",
        "admin.actor_permission_grants",
        "admin.agent_credentials",
        "admin.agent_credential_bindings",
        "admin.agents",
        "admin.held_executions",
        "admin.jobs",
        "admin.oauth_client_grants",
        "admin.oauth_clients",
        "admin.refresh_tokens",
        "admin.user_permission_grants",
        "admin.users",
        "control.credentials",
        "control.agent_permission_rules",
        "control.permission_rule_sets",
        "control.permission_rule_set_rules",
        "control.oauth_app_registrations",
    }
)
_BROKER_READS = frozenset(
    {
        "admin.execution_records",
        "admin.held_executions",
        "admin.job_results",
        "admin.jobs",
        "control.authorization_code_app_registration_details",
        "control.basic_credentials",
        "control.credentials",
        "control.customer_api_keys",
        "control.device_authorization_app_registration_details",
        "control.device_authorization_credentials",
        "control.oauth_app_registrations",
        "control.oauth_client_credentials",
        "control.oauth_tokens",
        "control.sigv4_credentials",
        "control.token_value_credentials",
    }
)
#: Both roles read the whole registry (the catalog the call is resolved against).
_REGISTRY_SCHEMA = "registry"

#: Tables the role may write, and how.
_POLICY_WRITES = {
    "INSERT": {"admin.events", "admin.held_executions", "admin.jobs"},
}
_BROKER_WRITES = {
    "INSERT": {
        "admin.events",
        "admin.execution_records",
        "admin.job_results",
        "admin.jobs",
    },
    "UPDATE": {
        "admin.execution_records",
        "admin.job_results",
        "admin.jobs",
        "control.oauth_tokens",
    },
}
#: The only columns of the bindings table the policy role may change: a use and the idle clock.
_BINDING_USE_COLUMNS = frozenset({"quota_remaining", "last_used_at", "idle_warned_at"})
#: ``control.connect_sessions`` columns the policy role must not read.
_CONNECT_SECRET_COLUMNS = ("pkce_code_verifier", "poll_token")


@pytest.fixture()
async def catalog(integration_config: AppConfig) -> AsyncIterator[AsyncEngine]:
    """The database as its superuser, which can read every schema's catalog."""
    engine = create_async_engine(
        get_database_url(superuser_config(integration_config.databases.admin))
    )
    yield engine
    await engine.dispose()


async def _tables(engine: AsyncEngine) -> list[str]:
    async with engine.connect() as session:
        rows = await session.execute(
            text(
                "SELECT table_schema || '.' || table_name FROM information_schema.tables "
                "WHERE table_schema IN ('admin', 'control', 'registry') "
                "AND table_type = 'BASE TABLE' AND table_name <> 'alembic_version' "
                "ORDER BY 1"
            )
        )
        return [row[0] for row in rows]


async def _privilege(engine: AsyncEngine, role: str, table: str, privilege: str) -> bool:
    async with engine.connect() as session:
        return bool(
            (
                await session.execute(
                    text("SELECT has_table_privilege(:role, :table, :privilege)"),
                    {"role": role, "table": table, "privilege": privilege},
                )
            ).scalar_one()
        )


async def _column_privilege(
    engine: AsyncEngine, role: str, table: str, column: str, kind: str
) -> bool:
    async with engine.connect() as session:
        return bool(
            (
                await session.execute(
                    text("SELECT has_column_privilege(:role, :table, :column, :kind)"),
                    {"role": role, "table": table, "column": column, "kind": kind},
                )
            ).scalar_one()
        )


async def test_the_policy_role_reads_no_table_that_holds_credential_material(
    catalog: AsyncEngine,
) -> None:
    tables = await _tables(catalog)
    assert set(tables) >= _SECRET_TABLES

    for table in tables:
        reads = await _privilege(catalog, "policy_user", table, "SELECT")
        expected = table in _POLICY_READS or table.startswith(f"{_REGISTRY_SCHEMA}.")
        assert reads is expected, f"policy_user SELECT on {table}: expected {expected}"
        if table in _SECRET_TABLES:
            assert not reads, f"policy_user can read {table}, which holds a secret"


async def test_the_broker_role_reads_no_policy(catalog: AsyncEngine) -> None:
    tables = await _tables(catalog)

    for table in tables:
        reads = await _privilege(catalog, "broker_user", table, "SELECT")
        expected = table in _BROKER_READS or table.startswith(f"{_REGISTRY_SCHEMA}.")
        assert reads is expected, f"broker_user SELECT on {table}: expected {expected}"
    for policy_table in (
        "control.agent_permission_rules",
        "control.permission_rule_sets",
        "control.permission_rule_set_rules",
        "admin.agent_credential_bindings",
        "admin.access_tokens",
        "admin.agents",
        "admin.users",
        "admin.actor_permission_grants",
    ):
        assert not await _privilege(catalog, "broker_user", policy_table, "SELECT")


@pytest.mark.parametrize(
    ("role", "writes"), [("policy_user", _POLICY_WRITES), ("broker_user", _BROKER_WRITES)]
)
async def test_each_role_writes_only_what_it_records(
    catalog: AsyncEngine, role: str, writes: dict[str, set[str]]
) -> None:
    for table in await _tables(catalog):
        for privilege in ("INSERT", "UPDATE", "DELETE", "TRUNCATE"):
            granted = await _privilege(catalog, role, table, privilege)
            expected = table in writes.get(privilege, set())
            assert granted is expected, f"{role} {privilege} on {table}: expected {expected}"


async def test_the_policy_role_changes_only_a_bindings_use_and_idle_clock(
    catalog: AsyncEngine,
) -> None:
    table = "admin.agent_credential_bindings"
    async with catalog.connect() as session:
        columns = [
            row[0]
            for row in await session.execute(
                text(
                    "SELECT column_name FROM information_schema.columns "
                    "WHERE table_schema = 'admin' AND table_name = 'agent_credential_bindings'"
                )
            )
        ]
    assert set(columns) >= _BINDING_USE_COLUMNS

    for column in columns:
        writable = await _column_privilege(catalog, "policy_user", table, column, "UPDATE")
        assert writable is (column in _BINDING_USE_COLUMNS), f"policy_user UPDATE of {column}"


async def test_the_policy_role_cannot_read_a_connect_flows_secrets(
    catalog: AsyncEngine,
) -> None:
    table = "control.connect_sessions"
    for column in _CONNECT_SECRET_COLUMNS:
        assert not await _column_privilege(catalog, "policy_user", table, column, "SELECT")
    assert await _column_privilege(catalog, "policy_user", table, "state", "SELECT")


async def _as_role(config: AppConfig, role: str, database: str, statement: str) -> str | None:
    """Run *statement* connected as *role*; the SQLSTATE it failed with, or ``None``."""
    base = getattr(config.databases, database)
    login = base.model_copy(update={"user": role, "password": SecretStr(ROLES[role])})
    engine = create_async_engine(get_database_url(login))
    try:
        async with engine.connect() as conn:
            # As the application does: the surface's schema is first on the path.
            await conn.execute(text(f"SET search_path TO {database}"))
            await conn.execute(text(statement))
    except DBAPIError as exc:
        return str(getattr(exc.orig, "sqlstate", None) or getattr(exc.orig, "pgcode", None))
    finally:
        await engine.dispose()
    return None


@pytest.mark.parametrize(
    ("role", "database", "statement"),
    [
        ("policy_user", "control", "SELECT encrypted_key FROM customer_api_keys"),
        ("policy_user", "control", "SELECT * FROM oauth_tokens"),
        ("policy_user", "control", "SELECT poll_token FROM connect_sessions"),
        ("policy_user", "control", "UPDATE credentials SET active = false"),
        ("policy_user", "admin", "UPDATE agent_credential_bindings SET suspended = false"),
        ("policy_user", "admin", "DELETE FROM events"),
        ("broker_user", "control", "SELECT * FROM agent_permission_rules"),
        ("broker_user", "admin", "SELECT * FROM agent_credential_bindings"),
        ("broker_user", "admin", "SELECT * FROM access_tokens"),
        ("broker_user", "control", "UPDATE credentials SET active = false"),
        ("broker_user", "control", "INSERT INTO oauth_tokens (id) SELECT 'x' WHERE false"),
    ],
)
async def test_a_forbidden_statement_fails_for_the_role_that_runs_it(
    integration_config: AppConfig, role: str, database: str, statement: str
) -> None:
    assert await _as_role(integration_config, role, database, statement) == (
        _INSUFFICIENT_PRIVILEGE
    )


@pytest.mark.parametrize(
    ("role", "database", "statement"),
    [
        ("policy_user", "admin", "SELECT id FROM agents LIMIT 0"),
        ("policy_user", "control", "SELECT id FROM credentials LIMIT 0"),
        ("policy_user", "control", "SELECT state FROM connect_sessions LIMIT 0"),
        ("policy_user", "registry", "SELECT id FROM apis LIMIT 0"),
        (
            "policy_user",
            "admin",
            "UPDATE agent_credential_bindings SET quota_remaining = 0 WHERE false",
        ),
        ("broker_user", "control", "SELECT encrypted_key FROM customer_api_keys LIMIT 0"),
        ("broker_user", "control", "UPDATE oauth_tokens SET id = id WHERE false"),
        ("broker_user", "registry", "SELECT id FROM apis LIMIT 0"),
    ],
)
async def test_what_a_role_needs_is_permitted(
    integration_config: AppConfig, role: str, database: str, statement: str
) -> None:
    assert await _as_role(integration_config, role, database, statement) is None
