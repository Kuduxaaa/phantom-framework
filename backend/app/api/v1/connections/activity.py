"""
The audit trail (with its seals, integrity check and export), the
permission model and the connection status.
"""

from dataclasses import asdict
from typing import Any, Dict, Literal, Optional

from fastapi import APIRouter, Query
from fastapi.responses import StreamingResponse
from pydantic import BaseModel

from app.api.deps import Connections, SessionDep
from app.api.v1.connections.guard import UserOnly
from app.core.agents.permissions import applicable_matrix
from app.core.agents.presets import DEFAULT_PRESET, describe
from app.core.agents.rules import HARD_RULES
from app.repositories import AuditFilter
from app.schemas.connections import AuditPage, ConnectionsStatus, PermissionModel, PresetRead
from app.services.agents.audit_seals import AuditSeals


router = APIRouter(prefix='/connections', tags=['connections'], dependencies=UserOnly)


@router.get('/status', response_model=ConnectionsStatus)
async def connection_status(connections: Connections) -> ConnectionsStatus:
    """
    Authentication mode (`dev_mode` drives the interface banner), token,
    agent and stream counts, audited operations of the last 24 hours.
    """

    return await connections.registry.status()


@router.get('/permissions', response_model=PermissionModel)
async def permission_model() -> PermissionModel:
    """
    Grantable actions per resource, the presets and the hard rules.
    """

    return PermissionModel(
        applicable     = applicable_matrix(),
        presets        = [PresetRead.model_validate(item) for item in describe()],
        default_preset = DEFAULT_PRESET,
        hard_rules     = list(HARD_RULES),
    )


@router.get('/activity', response_model=AuditPage)
async def activity(
    connections: Connections,
    agent_id:    Optional[str] = Query(default=None, max_length=24),
    token_id:    Optional[int] = Query(default=None, ge=1),
    outcome:     Optional[Literal['ok', 'denied', 'error']] = None,
    before:      Optional[int] = Query(default=None, ge=1),
    limit:       int = Query(default=50, ge=1, le=200),
) -> AuditPage:
    """
    Audited operations, newest first; `next_before` continues the page.
    """

    agent = await connections.registry.agent(agent_id) if agent_id else None

    return await connections.audit.page(AuditFilter(
        agent_id  = agent.id if agent is not None else None,
        token_id  = token_id,
        outcome   = outcome,
        before_id = before,
        limit     = limit,
    ))


class AuditIntegrity(BaseModel):
    """
    The audit trail's verification: `ok` when every sealed block and link
    matches; `head_hash` is the value to keep outside Phantom.
    """

    ok:            bool
    seals:         int
    sealed_rows:   int
    unsealed_rows: int
    head_hash:     str
    anchor:        str
    broken:        Optional[Dict[str, Any]] = None


@router.get('/activity/integrity', response_model=AuditIntegrity)
async def audit_integrity(session: SessionDep) -> AuditIntegrity:
    """
    Recompute the sealed audit trail and report the first block that does
    not match (`docs/reference/audit.md`).
    """

    return AuditIntegrity(**asdict(await AuditSeals(session).verify()))


@router.post('/activity/seal', response_model=AuditIntegrity)
async def seal_audit(session: SessionDep) -> AuditIntegrity:
    """
    Seal the rows written since the last seal now, then verify.
    """

    seals = AuditSeals(session)
    await seals.seal()

    return AuditIntegrity(**asdict(await seals.verify()))


@router.get('/activity/export')
async def export_audit(session: SessionDep) -> StreamingResponse:
    """
    The whole remaining trail as JSON lines: the seals with their hashes,
    then every row with its digest.
    """

    seals = AuditSeals(session)
    await seals.seal()

    return StreamingResponse(
        seals.export(),
        media_type = 'application/x-ndjson',
        headers    = {'Content-Disposition': 'attachment; filename="phantom-audit.jsonl"', 'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff'},
    )
