"""
Task use cases of the working agent: claim, progress, complete, fail.

A claim moves `queued → delivered` with a conditional update and hands
out a lease, so a second claim of the same task gets `409 conflict`.
Progress (which moves `delivered → running` the first time and renews
the lease), completion and failure must present the current lease; a
stale or expired lease gets `409` too, which protects against duplicate
delivery after a lease ran out and the task was handed out again.
"""

import secrets

from typing import List, Optional

from app.core.bridge.plan import PlanStep, plan_value
from app.core.agents.permissions import Action
from app.core.agents.principal import Principal
from app.core.bridge.refs import Ref, stored_refs
from app.core.bridge.tasks import TaskState
from app.core.clock import utc_now
from app.core.exceptions import ConflictError, InvalidStateError
from app.schemas.bridge import TaskClaimed, TaskError, TaskRead
from app.services.bridge.task_base import RELEASED, TaskBase


class TaskWorkService(TaskBase):
    """
    Lease-holding task use cases.
    """

    async def claim(self, principal: Optional[Principal], task_id: int, lease_seconds: Optional[int] = None) -> TaskClaimed:
        """
        Take a queued task.

        Raises:
            ConflictError: Already claimed (delivered or running).
            InvalidStateError: The task is not queued.
        """

        agent_id = self.agent_id_of(principal)
        task = await self.task(principal, task_id, Action.UPDATE)

        if task.state in (TaskState.DELIVERED.value, TaskState.RUNNING.value, TaskState.AWAITING_APPROVAL.value):
            raise ConflictError(f'Task {task.id} is already claimed', details={'task_id': task.id, 'state': task.state})

        if task.state != TaskState.QUEUED.value:
            raise InvalidStateError(f'Task {task.id} is {task.state}', details={'task_id': task.id, 'state': task.state})

        lease_id = secrets.token_hex(16)
        expires = self.lease_until(lease_seconds)

        await self.transition(task, TaskState.DELIVERED, {
            'lease_id':          lease_id,
            'lease_expires_at':  expires,
            'assigned_agent_id': agent_id,
            'attempts':          (task.attempts or 0) + 1,
        }, 'claimed')

        await self.commit_and_publish()

        return TaskClaimed(task=await self.read(task, principal), lease_id=lease_id, lease_expires_at=expires)

    async def progress(
        self,
        principal:     Optional[Principal],
        task_id:       int,
        lease_id:      str,
        percent:       Optional[float] = None,
        text:          Optional[str] = None,
        lease_seconds: Optional[int] = None,
        plan:          Optional[List[PlanStep]] = None,
    ) -> TaskRead:
        """
        Report progress under the lease and renew it; the first report
        starts the task (`delivered → running`). A plan replaces the
        task's plan; a report without one keeps it.
        """

        self.agent_id_of(principal)

        task = await self.task(principal, task_id, Action.UPDATE)

        self.leased(task, lease_id)

        report = {'percent': percent, 'text': text}
        kept = plan_value(plan, task.progress)

        if kept is not None:
            report['plan'] = kept

        values = {'progress': report, 'lease_expires_at': self.lease_until(lease_seconds)}

        if task.state == TaskState.DELIVERED.value:
            await self.transition(task, TaskState.RUNNING, {**values, 'started_at': utc_now()}, 'started', lease_id=lease_id)
        else:
            await self.transition(task, TaskState.RUNNING, values, None, lease_id=lease_id, sources=(TaskState.RUNNING.value,))

        await self.commit_and_publish()

        return await self.read(task, principal)

    async def complete(
        self,
        principal:   Optional[Principal],
        task_id:     int,
        lease_id:    str,
        result_text: Optional[str] = None,
        result_refs: Optional[List[Ref]] = None,
    ) -> TaskRead:
        """
        Complete a task under the lease.
        """

        self.agent_id_of(principal)

        task = await self.task(principal, task_id, Action.UPDATE)

        self.leased(task, lease_id)

        await self.transition(task, TaskState.COMPLETED, {
            **RELEASED,
            'result_text':  result_text,
            'result_refs':  stored_refs(result_refs),
            'completed_at': utc_now(),
        }, 'completed', lease_id=lease_id)

        await self.commit_and_publish()

        return await self.read(task, principal)

    async def fail(self, principal: Optional[Principal], task_id: int, lease_id: str, error: TaskError) -> TaskRead:
        """
        Fail a task under the lease.
        """

        self.agent_id_of(principal)

        task = await self.task(principal, task_id, Action.UPDATE)

        self.leased(task, lease_id)

        await self.transition(task, TaskState.FAILED, {
            **RELEASED,
            'error':        error.model_dump(),
            'completed_at': utc_now(),
        }, error.code, lease_id=lease_id)

        await self.commit_and_publish()

        return await self.read(task, principal)
