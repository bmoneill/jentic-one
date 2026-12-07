"""A queued execution re-authorized by the ``policy`` service, against real databases.

The worker asks the service (``kind: queued``) what it would otherwise ask its
own policy code, and must get the same verdict and the same actor read: parity
is the whole point. The service also checks the running job the broker names, so
a broker cannot ask for an actor that has no job to run.
"""

from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from dataclasses import replace
from typing import Any

import httpx
import pytest
from fastapi import FastAPI
from pydantic import SecretStr
from sqlalchemy import delete, select, update

from jentic_one.admin.core.schema.agent_credential_bindings import AgentCredentialBinding
from jentic_one.admin.core.schema.agents import Agent
from jentic_one.admin.core.schema.jobs import Job
from jentic_one.broker.adapters.remote_pdp import RemotePdp
from jentic_one.broker.core.setup import (
    build_queued_execution_authorizer,
    build_worker_actor_status,
)
from jentic_one.broker.repos.job_repo import RunningJobs
from jentic_one.broker.web.errors import install_broker_error_handlers
from jentic_one.policy.web.app import max_decision_body_bytes
from jentic_one.policy.web.routers import decisions
from jentic_one.shared.auth.permission_catalog import BROKER_EXECUTE_PERMISSION
from jentic_one.shared.config import WorkerConfig
from jentic_one.shared.context import Context
from jentic_one.shared.jobs.execution_handler import ExecutionHandler
from jentic_one.shared.jobs.handlers import JobHandlerRegistry
from jentic_one.shared.jobs.protocols import QueuedExecutionRequest
from jentic_one.shared.jobs.worker import WorkerLoop
from jentic_one.shared.models.jobs import JobKind, JobStatus
from tests.integration.broker.test_queued_execution_authorization import (
    _queue_job,
    _RecordingExecutor,
    _RecordingInjector,
    _request,
    _seed_bound_agent,
    clean_tables,  # noqa: F401  (fixture)
)
from tests.integration.roles import as_role

pytestmark = pytest.mark.integration

_TOKEN = "internal-token"  # pragma: allowlist secret


@asynccontextmanager
async def _service(ctx: Context) -> AsyncIterator[RemotePdp]:
    """The policy service's queued endpoints over real components, and a client for them."""
    app = FastAPI()
    app.include_router(decisions.router)
    install_broker_error_handlers(app)
    app.state.policy_internal_token = SecretStr(_TOKEN)
    app.state.policy_max_body_bytes = max_decision_body_bytes(ctx)
    app.state.policy_queued_authorizer = build_queued_execution_authorizer(ctx)
    app.state.policy_actor_status = build_worker_actor_status(ctx)
    app.state.policy_running_jobs = RunningJobs(ctx.admin_db)
    client = httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app, raise_app_exceptions=False),
        base_url="http://policy",
        headers={"Authorization": f"Bearer {_TOKEN}"},
    )
    try:
        yield RemotePdp(client, timeout_s=5.0)
    finally:
        await client.aclose()


async def _running_job(
    ctx: Context,
    agent_id: str,
    *,
    status: JobStatus = JobStatus.RUNNING,
    kind: JobKind = JobKind.EXECUTION,
) -> str:
    async with ctx.admin_db.session() as session:
        job = Job(kind=kind, status=status, created_by=agent_id, actor_type="agent")
        session.add(job)
        await session.commit()
        return str(job.id)


@pytest.fixture()
async def clean_jobs(integration_context: Context) -> AsyncIterator[None]:
    yield
    async with integration_context.admin_db.session() as session:
        await session.execute(delete(Job))
        await session.commit()


async def _verdicts(
    ctx: Context, remote: RemotePdp, request: QueuedExecutionRequest
) -> tuple[object, object]:
    local = await build_queued_execution_authorizer(ctx).authorize(request)
    return await remote.authorize(request), local


async def test_a_still_authorized_job_gets_the_same_verdict_from_the_service(
    integration_context: Context,
    clean_tables: None,  # noqa: F811
    clean_jobs: None,
) -> None:
    ctx = integration_context
    agent_id, credential_id = await _seed_bound_agent(ctx)
    job_id = await _running_job(ctx, agent_id)
    request = replace(_request(agent_id, credential_id), job_id=job_id)

    async with _service(ctx) as remote:
        remote_verdict, local_verdict = await _verdicts(ctx, remote, request)

    assert remote_verdict == local_verdict
    assert remote_verdict.allowed is True  # type: ignore[attr-defined]
    assert remote_verdict.allowed_credential_ids == (credential_id,)  # type: ignore[attr-defined]


@pytest.mark.parametrize("change", ["suspend", "unbind"])
async def test_a_revoked_job_gets_the_same_denial_from_the_service(
    integration_context: Context,
    clean_tables: None,  # noqa: F811
    clean_jobs: None,
    change: str,
) -> None:
    ctx = integration_context
    agent_id, credential_id = await _seed_bound_agent(ctx)
    job_id = await _running_job(ctx, agent_id)
    async with ctx.admin_db.session() as session:
        if change == "suspend":
            await session.execute(
                update(Agent).where(Agent.id == agent_id).values(status="suspended")
            )
        else:
            await session.execute(
                delete(AgentCredentialBinding).where(AgentCredentialBinding.agent_id == agent_id)
            )
        await session.commit()
    request = replace(_request(agent_id, credential_id), job_id=job_id)

    async with _service(ctx) as remote:
        remote_verdict, local_verdict = await _verdicts(ctx, remote, request)

    assert remote_verdict == local_verdict
    assert remote_verdict.allowed is False  # type: ignore[attr-defined]
    assert remote_verdict.problem is not None  # type: ignore[attr-defined]


@pytest.mark.parametrize("case", ["no_job_id", "unknown_job", "not_running", "other_actors_job"])
async def test_the_service_authorizes_only_for_the_actor_of_a_running_job(
    integration_context: Context,
    clean_tables: None,  # noqa: F811
    clean_jobs: None,
    case: str,
) -> None:
    ctx = integration_context
    agent_id, credential_id = await _seed_bound_agent(ctx)
    base = _request(agent_id, credential_id)
    if case == "no_job_id":
        request = base
    elif case == "unknown_job":
        request = replace(base, job_id="job_does_not_exist")
    elif case == "not_running":
        request = replace(base, job_id=await _running_job(ctx, agent_id, status=JobStatus.QUEUED))
    else:
        request = replace(base, job_id=await _running_job(ctx, "agnt_someone_else"))

    async with _service(ctx) as remote:
        verdict = await remote.authorize(request)

    # Everything else about the request is valid: it is refused for the job alone.
    assert verdict.allowed is False
    assert verdict.problem is not None
    assert verdict.problem["status"] == 401


async def test_the_service_reads_an_actors_authority_as_the_worker_would(
    integration_context: Context,
    clean_tables: None,  # noqa: F811
    clean_jobs: None,
) -> None:
    ctx = integration_context
    agent_id, _ = await _seed_bound_agent(ctx)
    local = build_worker_actor_status(ctx)
    asked: dict[str, Any] = {
        "actor_type": "agent",
        "permission": BROKER_EXECUTE_PERMISSION,
        "auth_token_sha256": "abcd" * 16,
        "auth_method": "jwt",
    }

    async with _service(ctx) as remote:
        live = await remote.authority(actor_id=agent_id, **asked)
        assert live == await local.authority(actor_id=agent_id, **asked)
        assert (live.active, live.holds_permission) == (True, True)

        async with ctx.admin_db.session() as session:
            await session.execute(
                update(Agent).where(Agent.id == agent_id).values(status="suspended")
            )
            await session.commit()
        gone = await remote.authority(actor_id=agent_id, **asked)

    assert gone == await local.authority(actor_id=agent_id, **asked)
    assert gone.active is False


async def test_running_jobs_names_the_actor_of_a_claimed_execution_only(
    integration_context: Context,
    clean_tables: None,  # noqa: F811
    clean_jobs: None,
) -> None:
    ctx = integration_context
    agent_id, _ = await _seed_bound_agent(ctx)
    running = await _running_job(ctx, agent_id)
    queued = await _running_job(ctx, agent_id, status=JobStatus.QUEUED)
    other_kind = await _running_job(ctx, agent_id, kind=JobKind.IMPORT)
    jobs = RunningJobs(ctx.admin_db)

    assert await jobs.actor(running) == (agent_id, "agent")
    assert await jobs.actor(queued) is None
    assert await jobs.actor(other_kind) is None
    assert await jobs.actor("job_missing") is None


async def _tick_through_the_service(
    ctx: Context, remote: RemotePdp
) -> tuple[_RecordingExecutor, _RecordingInjector]:
    """One real worker tick whose re-authorization and actor read go to the service."""
    executor = _RecordingExecutor()
    injector = _RecordingInjector()
    registry = JobHandlerRegistry()
    registry.register(
        JobKind.EXECUTION,
        ExecutionHandler(
            executor=executor,
            credential_injector=injector,
            execution_authorizer=remote,
            actor_status=remote,
        ),
    )
    assert await WorkerLoop(ctx.admin_db, registry, worker_config=WorkerConfig())._tick() is True
    return executor, injector


async def test_a_queued_job_runs_when_the_service_authorizes_it(
    integration_context: Context,
    clean_tables: None,  # noqa: F811
    clean_jobs: None,
) -> None:
    ctx = integration_context
    agent_id, credential_id = await _seed_bound_agent(ctx)
    await _queue_job(ctx, agent_id, credential_id)

    async with _service(ctx) as remote:
        executor, injector = await _tick_through_the_service(ctx, remote)

    assert injector.calls == 1
    assert len(executor.requests) == 1


async def test_a_queued_job_the_service_refuses_never_reaches_credentials_or_upstream(
    integration_context: Context,
    clean_tables: None,  # noqa: F811
    clean_jobs: None,
) -> None:
    ctx = integration_context
    agent_id, credential_id = await _seed_bound_agent(ctx)
    await _queue_job(ctx, agent_id, credential_id)
    async with ctx.admin_db.session() as session:
        await session.execute(update(Agent).where(Agent.id == agent_id).values(status="suspended"))
        await session.commit()

    async with _service(ctx) as remote:
        executor, injector = await _tick_through_the_service(ctx, remote)

    assert injector.calls == 0
    assert executor.requests == []


async def test_a_queued_job_with_the_service_down_runs_nothing(
    integration_context: Context,
    clean_tables: None,  # noqa: F811
    clean_jobs: None,
) -> None:
    ctx = integration_context
    agent_id, credential_id = await _seed_bound_agent(ctx)
    await _queue_job(ctx, agent_id, credential_id)
    down = RemotePdp(
        httpx.AsyncClient(
            transport=httpx.MockTransport(
                lambda _request: (_ for _ in ()).throw(httpx.ConnectError("down"))
            ),
            base_url="http://policy",
        ),
        timeout_s=1.0,
    )

    executor, injector = await _tick_through_the_service(ctx, down)

    assert injector.calls == 0
    assert executor.requests == []


async def test_the_service_decides_for_a_queued_job_as_the_policy_role(
    integration_context: Context,
    clean_tables: None,  # noqa: F811
    clean_jobs: None,
) -> None:
    """The queued checks read only what ``policy_user`` may read: the verdict, the actor
    read and the running-job check are the same with the service on that role."""
    ctx = integration_context
    agent_id, credential_id = await _seed_bound_agent(ctx)
    job_id = await _running_job(ctx, agent_id)
    request = replace(_request(agent_id, credential_id), job_id=job_id)
    local = build_queued_execution_authorizer(ctx)
    asked: dict[str, Any] = {
        "actor_type": "agent",
        "permission": BROKER_EXECUTE_PERMISSION,
        "auth_token_sha256": "abcd" * 16,
        "auth_method": "jwt",
    }

    async with (
        as_role(ctx, "policy_user", ["policy"]) as policy_ctx,
        _service(policy_ctx) as remote,
    ):
        verdict = await remote.authorize(request)
        live = await remote.authority(actor_id=agent_id, **asked)

    assert verdict == await local.authorize(request)
    assert verdict.allowed is True
    assert (live.active, live.holds_permission) == (True, True)


async def test_a_queued_job_runs_with_the_worker_and_the_service_on_their_own_roles(
    integration_context: Context,
    clean_tables: None,  # noqa: F811
    clean_jobs: None,
) -> None:
    """The worker claims, runs and records a job as ``broker_user`` while the service
    decides as ``policy_user``: the split needs nothing beyond what each may touch."""
    ctx = integration_context
    agent_id, credential_id = await _seed_bound_agent(ctx)
    job_id = await _queue_job(ctx, agent_id, credential_id)

    async with (
        as_role(ctx, "policy_user", ["policy"]) as policy_ctx,
        as_role(ctx, "broker_user", ["broker"]) as broker_ctx,
        _service(policy_ctx) as remote,
    ):
        executor, injector = await _tick_through_the_service(broker_ctx, remote)

    assert injector.calls == 1
    assert len(executor.requests) == 1
    async with ctx.admin_db.session() as session:
        status = (await session.execute(select(Job.status).where(Job.id == job_id))).scalar_one()
    assert status == JobStatus.COMPLETED
