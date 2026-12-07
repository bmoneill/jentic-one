"""Binding an agent to credentials for tests that drive delivery directly.

The policy decision point releases a credential only to an agent bound to it,
checked against the admin database itself. A test that calls
``CredentialService.inject`` for an agent therefore binds that agent first.
"""

from __future__ import annotations

from sqlalchemy import delete

from jentic_one.admin.core.schema.agent_credential_bindings import AgentCredentialBinding
from jentic_one.admin.core.schema.agents import Agent
from jentic_one.shared.context import Context


async def bind_agent(ctx: Context, agent_id: str, *credential_ids: str) -> None:
    """Make ``agent_id`` an active agent bound to each of ``credential_ids``."""
    async with ctx.admin_db.session() as session:
        if await session.get(Agent, agent_id) is None:
            session.add(
                Agent(id=agent_id, name=agent_id, registered_by="usr_test", status="active")
            )
            await session.flush()
        for credential_id in credential_ids:
            session.add(AgentCredentialBinding(agent_id=agent_id, credential_id=credential_id))
        await session.commit()


async def unbind_agent(ctx: Context, agent_id: str) -> None:
    """Remove the agent's bindings and the agent."""
    async with ctx.admin_db.session() as session:
        await session.execute(
            delete(AgentCredentialBinding).where(AgentCredentialBinding.agent_id == agent_id)
        )
        await session.execute(delete(Agent).where(Agent.id == agent_id))
        await session.commit()
