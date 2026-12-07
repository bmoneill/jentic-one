"""A started Context that reads and writes the databases as one of the split's roles."""

from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

import pytest
from pydantic import SecretStr
from sqlalchemy import text

from jentic_one.composition import build_context
from jentic_one.shared.config import AppConfig
from jentic_one.shared.context import Context
from tests.harness.postgres import ROLES, apply_surface_grants


async def ensure_grants(config: AppConfig) -> None:
    """Apply the per-surface grants to the test database, as an operator does after migrating.

    Grants are deployment config, not migrations, so a table or column that a
    migration recreates comes back without them (the migration tests do exactly
    that in this database). The script is idempotent.
    """
    if config.databases.admin.backend != "postgres":
        pytest.skip("database roles exist only on Postgres")
    await apply_surface_grants(config.databases.admin.name)


@asynccontextmanager
async def as_role(ctx: Context, role: str, apps: list[str]) -> AsyncIterator[Context]:
    """A started Context for *apps* whose databases are read and written as *role*."""
    config = ctx.config
    await ensure_grants(config)
    databases = config.databases.model_copy(
        update={
            name: getattr(config.databases, name).model_copy(
                update={"user": role, "password": SecretStr(ROLES[role])}
            )
            for name in ("registry", "admin", "control")
        }
    )
    restricted = build_context(config.model_copy(update={"databases": databases}), apps)
    async with restricted as started:
        for database in (started.admin_db, started.control_db, started.registry_db):
            async with database.session() as session:
                assert (await session.execute(text("SELECT current_user"))).scalar_one() == role
        yield started
