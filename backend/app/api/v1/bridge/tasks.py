"""
Bridge tasks and approvals.
"""

from typing import List, Literal, Optional

from fastapi import APIRouter, Query, status

from app.api.v1.bridge.deps import Bridge, Caller
from app.core.bridge.protocol import DEFAULT_PAGE, MAX_PAGE
from app.core.bridge.tasks import TaskState
from app.schemas.bridge import (
    ApprovalCreate,
    ApprovalDecision,
    ApprovalRead,
    TaskClaim,
    TaskClaimed,
    TaskComplete,
    TaskCreate,
    TaskFail,
    TaskProgress,
    TaskRead,
)


router = APIRouter(prefix='/bridge', tags=['bridge'])


@router.get('/tasks', response_model=List[TaskRead])
async def list_tasks(
    caller:          Caller,
    bridge:          Bridge,
    state:           Optional[List[TaskState]] = Query(default=None),
    conversation_id: Optional[int] = Query(default=None, ge=1),
    limit:           int = Query(default=DEFAULT_PAGE, ge=1, le=MAX_PAGE),
) -> List[TaskRead]:
    """
    Tasks of a workspace, newest first; an agent sees its own and unassigned ones.
    """

    return await bridge.tasks.page(caller, state, conversation_id, limit)


@router.post('/tasks', response_model=TaskRead, status_code=status.HTTP_201_CREATED)
async def create_task(payload: TaskCreate, caller: Caller, bridge: Bridge) -> TaskRead:
    """
    Queue a task.
    """

    return await bridge.tasks.create(caller, payload)


@router.get('/tasks/{task_id}', response_model=TaskRead)
async def get_task(task_id: int, caller: Caller, bridge: Bridge) -> TaskRead:
    """
    One task.
    """

    return await bridge.tasks.get(caller, task_id)


@router.post('/tasks/{task_id}/claim', response_model=TaskClaimed)
async def claim_task(task_id: int, caller: Caller, bridge: Bridge, payload: Optional[TaskClaim] = None) -> TaskClaimed:
    """
    Claim a queued task and take its lease; `409 conflict` when it is
    already claimed.
    """

    return await bridge.work.claim(caller, task_id, payload.lease_seconds if payload else None)


@router.post('/tasks/{task_id}/progress', response_model=TaskRead)
async def task_progress(task_id: int, payload: TaskProgress, caller: Caller, bridge: Bridge) -> TaskRead:
    """
    Report progress under the lease (renews it; the first report starts
    the task). `409` for a stale lease.
    """

    return await bridge.work.progress(caller, task_id, payload.lease_id, payload.percent, payload.text, plan=payload.plan)


@router.post('/tasks/{task_id}/complete', response_model=TaskRead)
async def complete_task(task_id: int, payload: TaskComplete, caller: Caller, bridge: Bridge) -> TaskRead:
    """
    Complete a task under the lease.
    """

    return await bridge.work.complete(caller, task_id, payload.lease_id, payload.result_text, payload.result_refs)


@router.post('/tasks/{task_id}/fail', response_model=TaskRead)
async def fail_task(task_id: int, payload: TaskFail, caller: Caller, bridge: Bridge) -> TaskRead:
    """
    Fail a task under the lease.
    """

    return await bridge.work.fail(caller, task_id, payload.lease_id, payload.error)


@router.post('/tasks/{task_id}/cancel', response_model=TaskRead)
async def cancel_task(task_id: int, caller: Caller, bridge: Bridge) -> TaskRead:
    """
    Cancel an open task (the user or the requesting agent).
    """

    return await bridge.tasks.cancel(caller, task_id)


@router.post('/tasks/{task_id}/pause', response_model=TaskRead)
async def pause_task(task_id: int, caller: Caller, bridge: Bridge) -> TaskRead:
    """
    Pause an open task (user only).
    """

    return await bridge.tasks.pause(caller, task_id)


@router.post('/tasks/{task_id}/resume', response_model=TaskRead)
async def resume_task(task_id: int, caller: Caller, bridge: Bridge) -> TaskRead:
    """
    Queue a paused task again (user only).
    """

    return await bridge.tasks.resume(caller, task_id)


@router.get('/approvals', response_model=List[ApprovalRead])
async def list_approvals(
    caller:   Caller,
    bridge:   Bridge,
    state:    Optional[List[Literal['pending', 'approved', 'denied', 'expired']]] = Query(default=None),
    standing: Optional[int] = Query(default=None, description='Only what is always allowed in this conversation'),
    limit:    int = Query(default=DEFAULT_PAGE, ge=1, le=MAX_PAGE),
) -> List[ApprovalRead]:
    """
    Approvals of a workspace, newest first; an agent sees its own.
    """

    if standing is not None:
        return await bridge.approvals.standing(caller, standing)

    return await bridge.approvals.page(caller, tuple(state or ()), limit)


@router.post('/approvals', response_model=ApprovalRead, status_code=status.HTTP_201_CREATED)
async def request_approval(payload: ApprovalCreate, caller: Caller, bridge: Bridge) -> ApprovalRead:
    """
    Ask the user to decide on an operation (agents).
    """

    return await bridge.approvals.request(caller, payload)


@router.get('/approvals/{approval_id}', response_model=ApprovalRead)
async def get_approval(approval_id: int, caller: Caller, bridge: Bridge) -> ApprovalRead:
    """
    One approval.
    """

    return await bridge.approvals.get(caller, approval_id)


@router.post('/approvals/{approval_id}', response_model=ApprovalRead)
async def decide_approval(approval_id: int, payload: ApprovalDecision, caller: Caller, bridge: Bridge) -> ApprovalRead:
    """
    Approve or deny (user only).
    """

    return await bridge.approvals.decide(caller, approval_id, payload.decision == 'approve', payload.note, payload.always)
