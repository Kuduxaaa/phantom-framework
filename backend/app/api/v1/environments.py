"""
Private execution environments (`docs/guides/execution-environments.md`).

`/execution-environments` is the user's: approve an environment, change
its workspace and networks, disable, rotate its token or remove it. Agents
are refused. `/workers` is the worker protocol: a worker presents its
environment token (not the workstation's access token) to claim a
queued scan, report log lines, progress and findings, lease requests
through the engagement gate and say how the scan ended. Every answer
tells the worker whether the user cancelled the scan.
"""

from typing import Annotated, List, Optional

from fastapi import APIRouter, Depends, Header, Request, Response, status

from app.api.deps import ContainerDep, SessionDep
from app.api.v1.settings import refuse_agent_transport
from app.core.exceptions import NotFoundError
from app.models import ExecutionEnvironment
from app.runtime.remote_scans import RemoteRun, RemoteScans
from app.schemas.execution_environment import (
    EnvironmentCreate, EnvironmentRead, EnvironmentSecret, EnvironmentUpdate,
    WorkerAck, WorkerClaim, WorkerComplete, WorkerFinding, WorkerLease, WorkerLeaseRead, WorkerLog, WorkerProgress,
)
from app.services.execution_environments import ExecutionEnvironments, environment_of


def user_only(request: Request) -> None:
    refuse_agent_transport(request, 'execution environments', 'Execution environments')


router = APIRouter(tags=['execution-environments'])
manage = APIRouter(prefix='/execution-environments', dependencies=[Depends(user_only)])
workers = APIRouter(prefix='/workers')


def remote(container: ContainerDep) -> RemoteScans:
    """
    The worker protocol's runtime, made once per container.
    """

    existing = getattr(container, 'remote_scans', None)

    if existing is None:
        existing = RemoteScans(container.session_factory, container.bus, container.runner)
        container.remote_scans = existing

    return existing


Remote = Annotated[RemoteScans, Depends(remote)]


def environments(session: SessionDep, scans: Remote) -> ExecutionEnvironments:
    return ExecutionEnvironments(session, scans.counts())


Environments = Annotated[ExecutionEnvironments, Depends(environments)]


@manage.get('', response_model=List[EnvironmentRead])
async def list_environments(items: Environments) -> List[EnvironmentRead]:
    """
    Approved environments with their queued and running scans.
    """

    return await items.list()


@manage.post('', response_model=EnvironmentSecret, status_code=status.HTTP_201_CREATED)
async def create_environment(payload: EnvironmentCreate, items: Environments) -> EnvironmentSecret:
    """
    Approve an environment for workspace and networks; its token is shown once.
    """

    return await items.create(payload)


@manage.patch('/{environment_id}', response_model=EnvironmentRead)
async def update_environment(environment_id: int, payload: EnvironmentUpdate, items: Environments) -> EnvironmentRead:
    """
    Rename, change workspace or networks, enable or disable.
    """

    return await items.update(environment_id, payload)


@manage.post('/{environment_id}/rotate', response_model=EnvironmentSecret)
async def rotate_environment(environment_id: int, items: Environments) -> EnvironmentSecret:
    """
    A new token; the old one stops working at once.
    """

    return await items.rotate(environment_id)


@manage.delete('/{environment_id}', status_code=status.HTTP_204_NO_CONTENT)
async def remove_environment(environment_id: int, items: Environments) -> Response:
    """
    Remove an environment; its queued scans are cancelled.
    """

    await items.remove(environment_id)

    return Response(status_code=status.HTTP_204_NO_CONTENT)


async def worker(session: SessionDep, authorization: Annotated[Optional[str], Header()] = None) -> ExecutionEnvironment:
    return await environment_of(session, authorization)


Worker = Annotated[ExecutionEnvironment, Depends(worker)]


def running(scans: RemoteScans, environment: ExecutionEnvironment, scan_id: int) -> RemoteRun:
    run = scans.run_of(environment, scan_id)

    if run is None:
        raise NotFoundError('Running scan of this environment', scan_id)

    return run


@workers.post('/claim', response_model=Optional[WorkerClaim])
async def claim(environment: Worker, scans: Remote) -> Optional[WorkerClaim]:
    """
    The next queued scan of this environment, now running; null when none.
    """

    return await scans.claim(environment)


@workers.post('/scans/{scan_id}/log', response_model=WorkerAck)
async def log(scan_id: int, payload: WorkerLog, environment: Worker, scans: Remote) -> WorkerAck:
    run = running(scans, environment, scan_id)
    await scans.log(run, payload.level, payload.text)

    return WorkerAck(cancelled=run.state.cancel_requested)


@workers.post('/scans/{scan_id}/progress', response_model=WorkerAck)
async def progress(scan_id: int, payload: WorkerProgress, environment: Worker, scans: Remote) -> WorkerAck:
    run = running(scans, environment, scan_id)
    await scans.progress(run, payload.stage, payload.done, payload.total)

    return WorkerAck(cancelled=run.state.cancel_requested)


@workers.post('/scans/{scan_id}/findings', response_model=WorkerAck)
async def finding(scan_id: int, payload: WorkerFinding, environment: Worker, scans: Remote) -> WorkerAck:
    run = running(scans, environment, scan_id)
    await scans.finding(run, payload)

    return WorkerAck(cancelled=run.state.cancel_requested)


@workers.post('/scans/{scan_id}/lease', response_model=WorkerLeaseRead)
async def lease(scan_id: int, payload: WorkerLease, environment: Worker, scans: Remote) -> WorkerLeaseRead:
    """
    Admit up to `count` requests through the workspace's engagement rules.
    """

    return scans.lease(running(scans, environment, scan_id), payload.count)


@workers.post('/scans/{scan_id}/complete', response_model=WorkerAck)
async def complete(scan_id: int, payload: WorkerComplete, environment: Worker, scans: Remote) -> WorkerAck:
    """
    How the scan ended; unused leased requests are given back.
    """

    run = running(scans, environment, scan_id)
    cancelled = run.state.cancel_requested
    await scans.finish(run, payload)

    return WorkerAck(cancelled=cancelled)


router.include_router(manage)
router.include_router(workers)
