"""
Attack endpoints: drafts, template parsing, estimates and the lifecycle
(`docs/guides/intruder.md`).

`/attacks/positions` is declared before `/attacks/{attack_id}` so it is
not read as an id.
"""

from typing import List, Optional

from fastapi import APIRouter, Response, status as http

from app.api.deps import Intruder
from app.schemas.intruder import AttackCreate, AttackRead, AttackSummary, AttackUpdate, EstimateRead, PositionsPreview, PositionsRequest, Status


router = APIRouter(prefix='/attacks', tags=['intruder'])


@router.get('', response_model=List[AttackSummary])
async def list_attacks(intruder: Intruder, status: Optional[Status] = None) -> List[AttackSummary]:
    """
    The workspace's attacks, newest first, with live rates of running ones.
    """

    return await intruder.attacks.list(status)


@router.post('', response_model=AttackRead, status_code=http.HTTP_201_CREATED)
async def create_attack(payload: AttackCreate, intruder: Intruder) -> AttackRead:
    """
    Save a draft from a template (with scheme, host, port) or a flow in
    history (`flow_id`). Announces `attack.updated` (created).
    """

    return await intruder.attacks.create(payload)


@router.post('/positions', response_model=PositionsPreview)
async def parse_positions(payload: PositionsRequest, intruder: Intruder) -> PositionsPreview:
    """
    Parse a marked template: positions, suggested positions (id-looking
    path segments and query, form, JSON and cookie values) and the request
    marked with the suggestions.
    """

    return await intruder.attacks.positions(payload)


@router.get('/{attack_id}', response_model=AttackRead)
async def get_attack(attack_id: int, intruder: Intruder) -> AttackRead:
    """
    One attack with its configuration and counters.
    """

    return await intruder.attacks.get(attack_id)


@router.patch('/{attack_id}', response_model=AttackRead)
async def update_attack(attack_id: int, payload: AttackUpdate, intruder: Intruder) -> AttackRead:
    """
    Rename an attack, or reconfigure a draft (409 otherwise).
    """

    return await intruder.attacks.update(attack_id, payload)


@router.delete('/{attack_id}', status_code=http.HTTP_204_NO_CONTENT)
async def delete_attack(attack_id: int, intruder: Intruder) -> Response:
    """
    Delete an attack and its results; a running attack is stopped first.
    """

    await intruder.attacks.delete(attack_id)

    return Response(status_code=http.HTTP_204_NO_CONTENT)


@router.post('/{attack_id}/estimate', response_model=EstimateRead)
async def estimate_attack(attack_id: int, intruder: Intruder) -> EstimateRead:
    """
    Exact request count, positions with their sets, warnings, and the
    problems and quota excesses that stop the attack from starting.
    """

    return await intruder.attacks.estimate(attack_id)


@router.post('/{attack_id}/start', response_model=AttackRead)
async def start_attack(attack_id: int, intruder: Intruder) -> AttackRead:
    """
    Start a draft. 422 with `problems` when the estimate has any (quota
    included), 409 when two attacks already run in the workspace.
    """

    return await intruder.control.start(attack_id)


@router.post('/{attack_id}/pause', response_model=AttackRead)
async def pause_attack(attack_id: int, intruder: Intruder) -> AttackRead:
    """
    Stop issuing requests at once; requests in flight finish.
    """

    return await intruder.control.pause(attack_id)


@router.post('/{attack_id}/resume', response_model=AttackRead)
async def resume_attack(attack_id: int, intruder: Intruder) -> AttackRead:
    """
    Resume a paused attack at its first request not sent.
    """

    return await intruder.control.resume(attack_id)


@router.post('/{attack_id}/cancel', response_model=AttackRead)
async def cancel_attack(attack_id: int, intruder: Intruder) -> AttackRead:
    """
    End a running or paused attack; its results are kept.
    """

    return await intruder.control.cancel(attack_id)
