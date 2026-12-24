"""
Agent Bridge task tools for agents that speak only MCP: claim a task and
report on it under its lease.
"""

from typing import Annotated, Any, Dict, List, Literal, Optional

from pydantic import Field

from app.core.bridge.plan import MAX_STEPS, PlanStep
from app.core.agents.context import current_principal
from app.core.agents.permissions import Action, Resource
from app.core.bridge.protocol import MAX_CONTENT, MAX_LEASE_SECONDS, MAX_REFS
from app.core.bridge.refs import Ref
from app.core.exceptions import InvalidValueError
from app.mcp.toolkit import Toolkit
from app.schemas.bridge import TaskError


TaskId = Annotated[int, Field(ge=1, description='Task id (from bridge_inbox tasks).')]

LeaseId = Annotated[str, Field(min_length=1, max_length=32, description='lease_id returned by task_claim.')]


def register(toolkit: Toolkit) -> None:
    """
    Register the Bridge task tools.

    Args:
        toolkit: Tool registry bound to the runtime.
    """

    @toolkit.tool('task_claim', requires=(Resource.BRIDGE, Action.UPDATE), workstation=True)
    async def task_claim(
        task_id:       TaskId,
        lease_seconds: Annotated[Optional[int], Field(ge=5, le=MAX_LEASE_SECONDS, description='Lease length; every task_update progress renews it.')] = None,
    ) -> Dict[str, Any]:
        """
        Claim a queued task. Fails with "conflict" when it is already claimed. Keep the lease_id: every task_update needs it.

        Returns:
            {task, lease_id, lease_expires_at}.
        """

        async with toolkit.services() as services:
            return await services.bridge.work.claim(current_principal(), task_id, lease_seconds)

    @toolkit.tool('task_update', requires=(Resource.BRIDGE, Action.UPDATE), workstation=True)
    async def task_update(
        task_id:       TaskId,
        lease_id:      LeaseId,
        status:        Annotated[Literal['progress', 'complete', 'fail'], Field(description='progress (renews the lease), complete or fail.')],
        percent:       Annotated[Optional[float], Field(ge=0, le=100, description='progress: how far, 0 to 100.')] = None,
        text:          Annotated[Optional[str], Field(max_length=MAX_CONTENT, description='progress: what is happening; complete: the result summary; fail: the error message.')] = None,
        result_refs:   Annotated[Optional[List[Ref]], Field(max_length=MAX_REFS, description='complete: references to what you produced (notes, findings, ...).')] = None,
        error_code:    Annotated[Optional[str], Field(max_length=48, pattern=r'^[a-z0-9_.-]+$', description='fail: a short error code.')] = None,
        plan:          Annotated[Optional[List[PlanStep]], Field(max_length=MAX_STEPS, description='progress: your whole plan as steps with states (pending, running, done, skipped, failed); the user sees it as a checklist. Omit to keep the last one.')] = None,
    ) -> Dict[str, Any]:
        """
        Report on a claimed task under its lease: progress, complete or fail. A stale lease fails with "conflict" (the task was handed out again); a cancelled task fails with "invalid_state".

        Returns:
            The task.
        """

        principal = current_principal()

        async with toolkit.services() as services:
            work = services.bridge.work

            if status == 'progress':
                return await work.progress(principal, task_id, lease_id, percent, (text or '')[:2000] or None, plan=plan)

            if status == 'complete':
                return await work.complete(principal, task_id, lease_id, text, result_refs)

            if not error_code:
                raise InvalidValueError('fail needs an error_code', details={'field': 'error_code'})

            return await work.fail(principal, task_id, lease_id, TaskError(code=error_code, message=(text or '')[:2000]))
