"""
System endpoints.

The setup endpoints tell the interface whether to show its first-run
onboarding; diagnostics report the state of every component, to the user
only, since they name local paths and the platform; the emergency stop
halts all active work until the user lifts it
(`docs/design/engagement-safety.md`). Finishing setup is user only: requests that arrive with MCP
transport headers or a bearer token are refused here, and the service
refuses calls made on an agent's behalf.
"""

from typing import Any, Dict, Optional

from fastapi import APIRouter, Query, Request
from fastapi.responses import PlainTextResponse
from pydantic import BaseModel, Field

from app.api.deps import ContainerDep, SessionDep, Setup
from app.api.v1.settings import AGENT_HEADERS, refuse_agent_transport
from app.core.exceptions import PermissionDeniedError
from app.schemas.setup import SetupRead
from app.schemas.usage import UsageRead
from app.services.diagnostics import DiagnosticsService
from app.services.metrics import exposition
from app.services.safety_service import SafetyService
from app.services.setup_service import SETUP_SETTING
from app.services.usage import summary as usage_summary


router = APIRouter(prefix='/system', tags=['system'])


@router.get('/health')
async def health() -> Dict[str, str]:
    """
    Liveness probe.

    Returns:
        Static healthy status.
    """

    return {'status': 'ok'}


@router.get('/info')
async def info(container: ContainerDep) -> Dict[str, Any]:
    """
    Product and runtime information for the client.

    Args:
        container: Runtime container.

    Returns:
        Name, version, available engines and proxy status.
    """

    return {
        'name':    container.settings.PROJECT_NAME,
        'version': container.settings.VERSION,
        'engines': [engine.name for engine in container.registry.available()],
        'proxy':   container.proxy.status().model_dump(mode='json'),
    }


@router.get('/diagnostics')
async def diagnostics(request: Request, container: ContainerDep) -> Dict[str, Any]:
    """
    The state of the database and its migrations, file storage and disk,
    scan workers, background tasks and the proxy (user only).

    Raises:
        PermissionDeniedError: The request comes through an agent transport.
    """

    if any(header in request.headers for header in AGENT_HEADERS):
        raise PermissionDeniedError('Diagnostics are shown to the user in the interface only', details={'setting': 'diagnostics'})

    return await DiagnosticsService(container).report()


class HaltRequest(BaseModel):
    """
    Why everything is being stopped.
    """

    reason: Optional[str] = Field(default=None, max_length=200)


def refuse_agents(request: Request, label: str) -> None:
    """
    Refuse a user-only safety control that comes through an agent
    transport.
    """

    if any(header in request.headers for header in AGENT_HEADERS):
        raise PermissionDeniedError(f'{label} is a user control in the interface', details={'setting': 'safety.halt'})


@router.get('/halt')
async def halt_state(container: ContainerDep) -> Dict[str, Any]:
    """
    Whether the emergency stop is on, since when, why, and what it stopped.
    """

    return container.safety.read()


@router.post('/halt')
async def halt(request: Request, payload: HaltRequest, session: SessionDep, container: ContainerDep) -> Dict[str, Any]:
    """
    Stop all active work now (user only): cancel scans and autopilot
    runs, pause Intruder attacks, cancel Repeater sends, and refuse new
    active work until resumed. Announces `safety.halt`.
    """

    refuse_agents(request, 'The emergency stop')

    return await SafetyService(session, container).halt(payload.reason)


@router.post('/resume')
async def resume(request: Request, session: SessionDep, container: ContainerDep) -> Dict[str, Any]:
    """
    Lift the emergency stop (user only). Paused attacks stay paused.
    """

    refuse_agents(request, 'Lifting the emergency stop')

    return await SafetyService(session, container).resume()


@router.get('/setup', response_model=SetupRead)
async def get_setup(setup: Setup) -> SetupRead:
    """
    Whether first-run setup is complete, and the workspace count. An install
    that already holds workspace counts as set up.
    """

    return await setup.status()


@router.post('/setup/complete', response_model=SetupRead)
async def complete_setup(request: Request, setup: Setup) -> SetupRead:
    """
    Mark first-run setup as finished (user only). Announces
    `settings.updated` with key `setup.completed`.
    """

    refuse_agent_transport(request, SETUP_SETTING, 'Setup')

    return await setup.complete()


@router.get('/usage', response_model=UsageRead)
async def workspace_usage(request: Request, session: SessionDep, days: int = Query(default=30, ge=1, le=365)) -> UsageRead:
    """
    What the workspace holds and did over the last days: flows, traffic and
    file bytes, findings, scans, requests sent to targets, model tokens
    and estimated cost; totals and the shared body store.
    """

    refuse_agent_transport(request, 'usage', 'Usage')

    return await usage_summary(session, days)


@router.get('/metrics', response_class=PlainTextResponse)
async def metrics(session: SessionDep, container: ContainerDep) -> PlainTextResponse:
    """
    Prometheus metrics (text exposition format): build, uptime, scan
    workers and queue, proxy, open findings by severity, webhook
    deliveries and unsealed audit rows; totals only.
    """

    return PlainTextResponse(await exposition(session, container), media_type='text/plain; version=0.0.4; charset=utf-8')
