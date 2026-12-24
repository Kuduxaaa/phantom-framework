"""
Scan and engine endpoints.
"""

from typing import List, Optional

import json

from fastapi import APIRouter, Query, Response, status

from app.api.deps import Scans
from app.api.v1.connections.guard import UserOnly
from app.models import ScanStatus
from app.schemas.scan import EngineInfo, ScanComparison, ScanConfig, ScanCreate, ScanDetail, ScanRead, ScanRetention, ScanTrafficRead, ScheduleCreate, ScheduleRead, ScheduleUpdate
from app.services.scan_compare import ScanCompareService
from app.services.scan_schedules import ScanScheduleService
from app.services.scan_defaults import defaults as scan_defaults, set_defaults as set_scan_defaults
from app.services.scan_retention import policy as retention_policy, prune_in, set_policy


router = APIRouter(tags=['scans'])


@router.get('/engines', response_model=List[EngineInfo])
async def list_engines(scans: Scans) -> List[EngineInfo]:
    """
    List engines available for scan pipelines.
    """

    return scans.engines()


@router.get('/vaults/{vault_id}/scans', response_model=List[ScanRead])
async def list_scans(
    vault_id:    int,
    scans:       Scans,
    target_id:   Optional[int] = None,
    scan_status: Optional[ScanStatus] = Query(default=None, alias='status'),
) -> List[ScanRead]:
    """
    List scans, newest first.
    """

    return await scans.list(vault_id, target_id, scan_status)


@router.post('/vaults/{vault_id}/scans', response_model=ScanRead, status_code=status.HTTP_202_ACCEPTED)
async def create_scan(vault_id: int, payload: ScanCreate, scans: Scans) -> ScanRead:
    """
    Validate and queue a scan; progress is streamed over the realtime channel.
    """

    return await scans.create(vault_id, payload)


@router.get('/scan-defaults', response_model=ScanConfig)
async def get_scan_defaults(scans: Scans) -> ScanConfig:
    """
    The configuration a new scan starts from.
    """

    return await scan_defaults(scans.session)


@router.put('/scan-defaults', response_model=ScanConfig, dependencies=UserOnly)
async def put_scan_defaults(payload: ScanConfig, scans: Scans) -> ScanConfig:
    """
    Set the configuration a new scan starts from.
    """

    return await set_scan_defaults(scans.session, scans.bus, payload)


@router.get('/scan-retention', response_model=ScanRetention)
async def get_retention(scans: Scans) -> ScanRetention:
    """
    How long finished scans are kept.
    """

    return await retention_policy(scans.session)


@router.put('/scan-retention', response_model=ScanRetention, dependencies=UserOnly)
async def put_retention(payload: ScanRetention, scans: Scans) -> ScanRetention:
    """
    Set how long finished scans are kept, and apply it at once.
    """

    saved = await set_policy(scans.session, scans.bus, payload)
    await prune_in(scans.session, scans.bus)

    return saved


@router.get('/vaults/{vault_id}/scan-schedules', response_model=List[ScheduleRead], dependencies=UserOnly)
async def list_schedules(vault_id: int, scans: Scans) -> List[ScheduleRead]:
    """
    The vault's scan schedules.
    """

    return await ScanScheduleService(scans.session, scans.bus, scans.runner, scans.registry).list_schedules(vault_id)


@router.post('/vaults/{vault_id}/scan-schedules', response_model=ScheduleRead, status_code=status.HTTP_201_CREATED, dependencies=UserOnly)
async def create_schedule(vault_id: int, payload: ScheduleCreate, scans: Scans) -> ScheduleRead:
    """
    Repeat a scan on an interval; each run is checked when it is due.
    """

    return await ScanScheduleService(scans.session, scans.bus, scans.runner, scans.registry).create_schedule(vault_id, payload)


@router.patch('/vaults/{vault_id}/scan-schedules/{schedule_id}', response_model=ScheduleRead, dependencies=UserOnly)
async def update_schedule(vault_id: int, schedule_id: int, payload: ScheduleUpdate, scans: Scans) -> ScheduleRead:
    """
    Rename a schedule, change its interval, or pause and resume it.
    """

    return await ScanScheduleService(scans.session, scans.bus, scans.runner, scans.registry).update_schedule(vault_id, schedule_id, payload)


@router.post('/vaults/{vault_id}/scan-schedules/{schedule_id}/run', response_model=ScheduleRead, dependencies=UserOnly)
async def run_schedule(vault_id: int, schedule_id: int, scans: Scans) -> ScheduleRead:
    """
    Run a schedule now, through the same checks as a new scan.
    """

    return await ScanScheduleService(scans.session, scans.bus, scans.runner, scans.registry).run_now(vault_id, schedule_id)


@router.delete('/vaults/{vault_id}/scan-schedules/{schedule_id}', status_code=status.HTTP_204_NO_CONTENT, dependencies=UserOnly)
async def delete_schedule(vault_id: int, schedule_id: int, scans: Scans) -> Response:
    """
    Delete a schedule; its scans stay.
    """

    await ScanScheduleService(scans.session, scans.bus, scans.runner, scans.registry).delete_schedule(vault_id, schedule_id)

    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.get('/vaults/{vault_id}/scans/{scan_id}', response_model=ScanDetail)
async def get_scan(vault_id: int, scan_id: int, scans: Scans) -> ScanDetail:
    """
    Get a scan with its activity log.
    """

    return await scans.detail(vault_id, scan_id)


@router.get('/vaults/{vault_id}/scans/{scan_id}/traffic', response_model=ScanTrafficRead, dependencies=UserOnly)
async def scan_traffic(vault_id: int, scan_id: int, scans: Scans) -> ScanTrafficRead:
    """
    The last requests a scan sent and the pages it found; what follows
    arrives as `scan.traffic` events.
    """

    return await scans.traffic(vault_id, scan_id)


@router.get('/vaults/{vault_id}/scans/{scan_id}/compare', response_model=ScanComparison)
async def compare_scan(vault_id: int, scan_id: int, scans: Scans, other_id: Optional[int] = None) -> ScanComparison:
    """
    What this scan observed against another scan of the same target
    (default: the last finished one before it): new, persisting, gone.
    """

    return await ScanCompareService(scans.session, scans.bus, scans.runner, scans.registry).compare(vault_id, scan_id, other_id)


@router.post('/vaults/{vault_id}/scans/{scan_id}/rerun', response_model=ScanRead, status_code=status.HTTP_202_ACCEPTED)
async def rerun_scan(vault_id: int, scan_id: int, scans: Scans) -> ScanRead:
    """
    Queue the same scan again; scope, engagement rules and the emergency
    stop are checked now.
    """

    return await ScanCompareService(scans.session, scans.bus, scans.runner, scans.registry).rerun(vault_id, scan_id)


@router.get('/vaults/{vault_id}/scans/{scan_id}/diagnostics')
async def scan_diagnostics(vault_id: int, scan_id: int, scans: Scans) -> Response:
    """
    The scan's configuration, timings, summary and log as a JSON file.
    """

    document = await ScanCompareService(scans.session, scans.bus, scans.runner, scans.registry).diagnostics(vault_id, scan_id)

    return Response(
        content    = json.dumps(document, ensure_ascii=False, indent=2),
        media_type = 'application/json',
        headers    = {'Content-Disposition': f'attachment; filename="scan-{scan_id}-diagnostics.json"', 'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff'},
    )


@router.post('/vaults/{vault_id}/scans/{scan_id}/pause', response_model=ScanRead)
async def pause_scan(vault_id: int, scan_id: int, scans: Scans) -> ScanRead:
    """
    Pause a running scan before its next request; it keeps its place.
    """

    return await scans.pause(vault_id, scan_id)


@router.post('/vaults/{vault_id}/scans/{scan_id}/resume', response_model=ScanRead)
async def resume_scan(vault_id: int, scan_id: int, scans: Scans) -> ScanRead:
    """
    Resume a paused scan.
    """

    return await scans.resume(vault_id, scan_id)


@router.post('/vaults/{vault_id}/scans/{scan_id}/cancel', response_model=ScanRead)
async def cancel_scan(vault_id: int, scan_id: int, scans: Scans) -> ScanRead:
    """
    Cancel a queued or running scan.
    """

    return await scans.cancel(vault_id, scan_id)


@router.delete('/vaults/{vault_id}/scans/{scan_id}', status_code=status.HTTP_204_NO_CONTENT)
async def delete_scan(vault_id: int, scan_id: int, scans: Scans) -> None:
    """
    Delete a finished scan; its findings are kept.
    """

    await scans.delete(vault_id, scan_id)
