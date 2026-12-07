"""Readiness for the ``policy`` surface: it can reach the data it decides from.

``/health`` says the process is alive. ``/ready`` says it can decide: each
database it reads answers a read of the table it decides from (the agents, the
permission rules, the catalog), so a lost connection and a missing grant both
show. A service that cannot read its policy data would refuse every call
anyway (the broker fails closed), so orchestrators should take it out of
rotation instead of leaving it to time out.
"""

from __future__ import annotations

import structlog
from fastapi import APIRouter, Request, Response
from sqlalchemy import text

from jentic_one.shared.context import Context

_logger = structlog.get_logger(__name__)

router = APIRouter()


@router.get("/ready", operation_id="policyReady", include_in_schema=False)
async def ready(request: Request, response: Response) -> dict[str, object]:
    """``200`` when every database the service reads answers; else ``503`` naming the first."""
    ctx: Context = request.app.state.ctx
    probes = {
        "admin": (ctx.admin_db, text("SELECT 1 FROM agents LIMIT 1")),
        "control": (ctx.control_db, text("SELECT 1 FROM agent_permission_rules LIMIT 1")),
        "registry": (ctx.registry_db, text("SELECT 1 FROM apis LIMIT 1")),
    }
    for name, (database, probe) in probes.items():
        try:
            async with database.session() as session:
                await session.execute(probe)
        except Exception:
            _logger.warning("policy_not_ready", database=name, exc_info=True)
            response.status_code = 503
            return {"status": "unready", "reason": f"{name}_database"}
    return {"status": "ready"}
