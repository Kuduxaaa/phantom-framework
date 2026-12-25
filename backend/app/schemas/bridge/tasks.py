"""
Bridge task and approval schemas.
"""

from datetime import datetime
from typing import Any, Dict, List, Literal, Optional

from pydantic import BaseModel, Field, model_validator

from app.core.bridge.plan import MAX_STEPS, PlanStep
from app.core.bridge.protocol import DEFAULT_MAX_ATTEMPTS, MAX_CONTENT, MAX_INSTRUCTIONS, MAX_LEASE_SECONDS, MAX_REFS
from app.core.bridge.refs import Ref
from app.schemas.bridge.conversations import BridgeBody, Participant
from app.schemas.connections import Instant


Code = Field(min_length=1, max_length=48, pattern=r'^[a-z0-9_.-]+$')


class TaskCreate(BridgeBody):
    """
    A new task. Without `assigned_agent_id` it goes to the conversation's
    agent; a task with neither is claimable by any agent of the workspace
    holding `bridge.update`. `context_refs` is the context the requester
    approves for the task.
    """
    conversation_id:   Optional[int] = Field(default=None, ge=1)
    assigned_agent_id: Optional[str] = Field(default=None, max_length=24)
    action:            str = Field(min_length=1, max_length=200)
    instructions:      str = Field(default='', max_length=MAX_INSTRUCTIONS)
    context_refs:      List[Ref] = Field(default_factory=list, max_length=MAX_REFS)
    max_attempts:      int = Field(default=DEFAULT_MAX_ATTEMPTS, ge=1, le=10)
    deadline_at:       Optional[datetime] = None
    sensitive:         bool = False


class TaskProgressValue(BaseModel):
    """
    How far a task is.
    """

    percent: Optional[float] = Field(default=None, ge=0, le=100)
    text:    Optional[str] = Field(default=None, max_length=2000)
    plan:    Optional[List[PlanStep]] = None


class TaskError(BaseModel):
    """
    Why a task failed.
    """

    code:    str = Code
    message: str = Field(default='', max_length=2000)


class TaskRead(BaseModel):
    """
    A task.
    """

    id:                  int
    conversation_id:     Optional[int]
    requested_by:        Participant
    assigned_agent_id:   Optional[str]
    action:              str
    instructions:        str
    context_refs:        List[dict]
    state:               str
    state_reason:        Optional[str]
    progress:            Optional[Dict[str, Any]]
    result_text:         Optional[str]
    result_refs:         List[dict]
    error:               Optional[Dict[str, Any]]
    attempts:            int
    max_attempts:        int
    lease_expires_at:    Instant
    deadline_at:         Instant
    sensitive:           bool
    created_at:          Instant
    updated_at:          Instant
    started_at:          Instant
    completed_at:        Instant
    cancel_requested_at: Instant


class TaskClaim(BridgeBody):
    """
    A claim; the lease lasts `lease_seconds` (the server default when
    omitted) and is renewed by every progress report.
    """

    lease_seconds: Optional[int] = Field(default=None, ge=5, le=MAX_LEASE_SECONDS)


class TaskClaimed(BaseModel):
    """
    The claimed task and its lease; only the claim answer carries the
    lease id.
    """

    task:             TaskRead
    lease_id:         str
    lease_expires_at: Instant


class TaskProgress(BridgeBody):
    """
    A progress report under the current lease.
    """

    lease_id: str = Field(min_length=1, max_length=32)
    percent:  Optional[float] = Field(default=None, ge=0, le=100)
    text:     Optional[str] = Field(default=None, max_length=2000)
    plan:     Optional[List[PlanStep]] = Field(default=None, max_length=MAX_STEPS, description='The whole plan, replacing the previous one; omit it to keep it.')


class TaskComplete(BridgeBody):
    """
    The end of a task under the current lease.
    """

    lease_id:    str = Field(min_length=1, max_length=32)
    result_text: Optional[str] = Field(default=None, max_length=MAX_CONTENT)
    result_refs: List[Ref] = Field(default_factory=list, max_length=MAX_REFS)


class TaskFail(BridgeBody):
    """
    A failure under the current lease.
    """

    lease_id: str = Field(min_length=1, max_length=32)
    error:    TaskError


class ApprovalCreate(BridgeBody):
    """
    A request for a human decision. With `task_id` the task (running,
    under the presented lease) waits in `awaiting_approval`.
    """

    conversation_id: Optional[int] = Field(default=None, ge=1)
    task_id:         Optional[int] = Field(default=None, ge=1)
    lease_id:        Optional[str] = Field(default=None, max_length=32)
    operation:       str = Field(min_length=1, max_length=120)
    resources:       List[Ref] = Field(default_factory=list, max_length=MAX_REFS)
    grant:           Optional[str] = Field(default=None, max_length=48, pattern=r'^[a-z_]+\.[a-z]+$')
    reason:          Optional[str] = Field(default=None, max_length=2000)
    expires_in:      Optional[int] = Field(default=None, ge=30, le=86_400)


class ApprovalDecision(BridgeBody):
    """
    The user's decision. `always` approves later calls of the same
    operation in this conversation too, until asking is turned on again.
    """

    decision: Literal['approve', 'deny']
    always:   bool = False
    note:     Optional[str] = Field(default=None, max_length=2000)

    @model_validator(mode='after')
    def only_approvals_stand(self) -> 'ApprovalDecision':
        """
        A denial is for one call.
        """

        if self.always and self.decision != 'approve':
            raise ValueError('only an approval can be given for later calls')

        return self


class ApprovalRead(BaseModel):
    """
    An approval.
    """

    id:              int
    conversation_id: Optional[int]
    task_id:         Optional[int]
    message_id:      Optional[int]
    requested_by:    Participant
    operation:       str
    resources:       List[dict]
    grant:           Optional[str]
    reason:          Optional[str]
    state:           Literal['pending', 'approved', 'denied', 'expired']
    expires_at:      Instant
    decided_at:      Instant
    decided_by:      Optional[str]
    note:            Optional[str]
    created_at:      Instant
