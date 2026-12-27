"""
Scan and engine endpoints.
"""

from typing import Annotated, List, Optional

import json

from fastapi import APIRouter, Query, Response, status

from app.api.deps import Scans
from app.api.v1.connections.guard import UserOnly
from app.models import ScanStatus
from app.schemas.scan import EngineInfo, ScanComparison, ScanConfig, ScanCreate, ScanDetail, ScanRead, ScanRerun, ScanRetention, ScanSession, ScanTrafficRead, ScheduleCreate, ScheduleRead, ScheduleUpdate, SentRequest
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


@router.get('/scans', response_model=List[ScanRead])
async def list_scans(
    scans:       Scans,
    target_id:   Optional[int] = None,
    scan_status: Optional[ScanStatus] = Query(default=None, alias='status'),
) -> List[ScanRead]:
    """
    List scans, newest first.
    """

    return await scans.list(target_id, scan_status)


@router.post('/scans', response_model=ScanRead, status_code=status.HTTP_202_ACCEPTED)
async def create_scan(payload: ScanCreate, scans: Scans) -> ScanRead:
    """
    Validate and queue a scan; progress is streamed over the realtime channel.
    """

    return await scans.create(payload)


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


@router.get('/scan-schedules', response_model=List[ScheduleRead], dependencies=UserOnly)
async def list_schedules(scans: Scans) -> List[ScheduleRead]:
    """
    The workspace's scan schedules.
    """

    return await ScanScheduleService(scans.session, scans.bus, scans.runner, scans.registry).list_schedules()


@router.post('/scan-schedules', response_model=ScheduleRead, status_code=status.HTTP_201_CREATED, dependencies=UserOnly)
async def create_schedule(payload: ScheduleCreate, scans: Scans) -> ScheduleRead:
    """
    Repeat a scan on an interval; each run is checked when it is due.
    """

    return await ScanScheduleService(scans.session, scans.bus, scans.runner, scans.registry).create_schedule(payload)


@router.patch('/scan-schedules/{schedule_id}', response_model=ScheduleRead, dependencies=UserOnly)
async def update_schedule(schedule_id: int, payload: ScheduleUpdate, scans: Scans) -> ScheduleRead:
    """
    Rename a schedule, change its interval, or pause and resume it.
    """

    return await ScanScheduleService(scans.session, scans.bus, scans.runner, scans.registry).update_schedule(schedule_id, payload)


@router.post('/scan-schedules/{schedule_id}/run', response_model=ScheduleRead, dependencies=UserOnly)
async def run_schedule(schedule_id: int, scans: Scans) -> ScheduleRead:
    """
    Run a schedule now, through the same checks as a new scan.
    """

    return await ScanScheduleService(scans.session, scans.bus, scans.runner, scans.registry).run_now(schedule_id)


@router.delete('/scan-schedules/{schedule_id}', status_code=status.HTTP_204_NO_CONTENT, dependencies=UserOnly)
async def delete_schedule(schedule_id: int, scans: Scans) -> Response:
    """
    Delete a schedule; its scans stay.
    """

    await ScanScheduleService(scans.session, scans.bus, scans.runner, scans.registry).delete_schedule(schedule_id)

    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.get('/scans/{scan_id}', response_model=ScanDetail)
async def get_scan(scan_id: int, scans: Scans) -> ScanDetail:
    """
    Get a scan with its activity log.
    """

    return await scans.detail(scan_id)


@router.get('/scans/{scan_id}/traffic', response_model=ScanTrafficRead, dependencies=UserOnly)
async def scan_traffic(scan_id: int, scans: Scans) -> ScanTrafficRead:
    """
    The last requests a scan sent and the pages it found; what follows
    arrives as `scan.traffic` events.
    """

    return await scans.traffic(scan_id)


@router.get('/scans/{scan_id}/traffic/page', response_model=List[SentRequest], dependencies=UserOnly)
async def scan_page_requests(scan_id: int, place: Annotated[str, Query(min_length=1, max_length=2000)], scans: Scans) -> List[SentRequest]:
    """
    The last requests of a scan to one page and to what is below it, as
    the history recorded them. `place` is host and path: `shop.test/cart`.
    """

    return await scans.page_requests(scan_id, place)


@router.get('/scans/{scan_id}/compare', response_model=ScanComparison)
async def compare_scan(scan_id: int, scans: Scans, other_id: Optional[int] = None) -> ScanComparison:
    """
    What this scan observed against another scan of the same target
    (default: the last finished one before it): new, persisting, gone.
    """

    return await ScanCompareService(scans.session, scans.bus, scans.runner, scans.registry).compare(scan_id, other_id)


@router.post('/scans/{scan_id}/rerun', response_model=ScanRead, status_code=status.HTTP_202_ACCEPTED)
async def rerun_scan(scan_id: int, scans: Scans, payload: Optional[ScanRerun] = None) -> ScanRead:
    """
    Queue the same scan again, with the changes given;
    scope, engagement rules and the emergency stop are checked now.
    """

    return await ScanCompareService(scans.session, scans.bus, scans.runner, scans.registry).rerun(scan_id, payload)


@router.get('/scans/{scan_id}/diagnostics')
async def scan_diagnostics(scan_id: int, scans: Scans) -> Response:
    """
    The scan's configuration, timings, summary and log as a JSON file.
    """

    document = await ScanCompareService(scans.session, scans.bus, scans.runner, scans.registry).diagnostics(scan_id)

    return Response(
        content    = json.dumps(document, ensure_ascii=False, indent=2),
        media_type = 'application/json',
        headers    = {'Content-Disposition': f'attachment; filename="scan-{scan_id}-diagnostics.json"', 'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff'},
    )


@router.post('/scans/{scan_id}/pause', response_model=ScanRead)
async def pause_scan(scan_id: int, scans: Scans) -> ScanRead:
    """
    Pause a running scan before its next request; it keeps its place.
    """

    return await scans.pause(scan_id)


@router.post('/scans/{scan_id}/resume', response_model=ScanRead)
async def resume_scan(scan_id: int, scans: Scans) -> ScanRead:
    """
    Resume a paused scan.
    """

    return await scans.resume(scan_id)


@router.put('/scans/{scan_id}/session', response_model=ScanRead, dependencies=UserOnly)
async def change_scan_session(scan_id: int, payload: ScanSession, scans: Scans) -> ScanRead:
    """
    Give a scan under way another session (`Cookie`, `Authorization`); a
    scan that waits for one goes on.
    """

    return await scans.change_session(scan_id, payload.headers)


@router.post('/scans/{scan_id}/cancel', response_model=ScanRead)
async def cancel_scan(scan_id: int, scans: Scans) -> ScanRead:
    """
    Cancel a queued or running scan.
    """

    return await scans.cancel(scan_id)


@router.delete('/scans/{scan_id}', status_code=status.HTTP_204_NO_CONTENT)
async def delete_scan(scan_id: int, scans: Scans) -> None:
    """
    Delete a finished scan; its findings are kept.
    """

    await scans.delete(scan_id)
