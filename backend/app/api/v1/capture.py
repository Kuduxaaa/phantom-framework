"""
Capture settings, history retention, pruning, storage statistics and
the integrity check of stored bodies; endpoints (`docs/guides/proxy/capture.md`).

Registered before the proxy router, so `/flows/stats` and
`/flows/prune` are matched before `/flows/{flow_id}`.
"""

from typing import Optional

from fastapi import APIRouter

from app.api.deps import ContainerDep, Retention, SessionDep
from app.repositories import flow_blobs
from app.schemas.capture import CaptureSettings, CaptureSettingsUpdate
from app.schemas.proxy import ProxyStatus, SessionLabelUpdate
from app.schemas.retention import BodyStoreStats, BodyStoreVerify, FlowStats, PruneRequest, PruneResult, RetentionPolicy, RetentionSettings


router = APIRouter(tags=['capture'])


@router.get('/proxy/capture', response_model=CaptureSettings)
async def capture_settings(container: ContainerDep) -> CaptureSettings:
    """
    What the proxy records, the body limits, the static preset and the
    capture counters since start.
    """

    return container.proxy.capture.settings()


@router.put('/proxy/capture', response_model=CaptureSettings)
async def update_capture_settings(payload: CaptureSettingsUpdate, container: ContainerDep) -> CaptureSettings:
    """
    Replace the capture settings.

    Traffic that is not recorded is still relayed. The body limit applies
    to new exchanges, replay and HAR import.
    """

    return await container.proxy.capture.configure(payload)


@router.put('/proxy/session-label', response_model=ProxyStatus)
async def set_session_label(payload: SessionLabelUpdate, container: ContainerDep) -> ProxyStatus:
    """
    Label every flow captured from now on (`label:` in the history
    search finds them); a null or blank label stops labelling. The label
    is not kept across restarts.
    """

    return await container.proxy.set_session_label(payload.label)


@router.get('/proxy/retention', response_model=RetentionSettings)
async def retention_settings(container: ContainerDep) -> RetentionSettings:
    """
    The retention policy and the outcome of the last scheduled run.
    """

    return container.proxy.retention.settings()


@router.put('/proxy/retention', response_model=RetentionSettings)
async def update_retention_settings(payload: RetentionPolicy, container: ContainerDep) -> RetentionSettings:
    """
    Replace the retention policy; scheduled runs start one interval later.
    """

    return await container.proxy.retention.configure(payload)


@router.get('/flows/stats', response_model=FlowStats)
async def flow_stats(retention: Retention) -> FlowStats:
    """
    Stored flows, body bytes, time range, sources, annotated flows and
    the exchanges the capture filter skipped since start.
    """

    return await retention.stats()


@router.post('/flows/prune', response_model=PruneResult)
async def prune_flows(retention: Retention, payload: Optional[PruneRequest] = None) -> PruneResult:
    """
    Apply retention limits to the workspace now (or preview with `dry_run`).

    Without `limits` the saved policy's limits apply. Annotated flows are
    kept unless `include_annotated`; the annotations of deleted flows are
    deleted with them.
    """

    return await retention.prune(payload or PruneRequest())


@router.get('/proxy/bodies', response_model=BodyStoreStats)
async def body_store(session: SessionDep) -> BodyStoreStats:
    """
    The store of captured bodies: distinct bodies, bytes, references and
    orphans.
    """

    bodies, size, references, orphans = await flow_blobs.stats(session)

    return BodyStoreStats(bodies=bodies, bytes=size, references=references, orphans=orphans)


@router.post('/proxy/bodies/verify', response_model=BodyStoreVerify)
async def verify_body_store(session: SessionDep) -> BodyStoreVerify:
    """
    Recompute the SHA-256 of every stored body and report those that no
    longer match; bodies no flow refers to are removed.
    """

    removed = await flow_blobs.prune_orphans(session)
    await session.commit()
    checked, broken = await flow_blobs.verify(session)

    return BodyStoreVerify(checked=checked, broken=broken, orphans_removed=removed)
