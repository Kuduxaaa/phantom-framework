"""
Task transitions shared by every task use case.

A transition is checked against the state machine, then applied with a
conditional update from the state that was read (and, for an agent's
change, its lease). If another change won the race, the update matches
no row and the caller gets `409 conflict`. Every transition records
`task.updated` in the same transaction.
"""

from datetime import datetime, timedelta
from typing import Any, Dict, Iterable, Optional

from app.core.agents.principal import Principal
from app.core.bridge.protocol import EventType
from app.core.bridge.tasks import FINAL, LEASED, TaskState, ensure_move
from app.core.exceptions import ConflictError, InvalidStateError
from app.models import AgentTask
from app.schemas.bridge import TaskRead
from app.services.agents.status import aware, utc_now
from app.services.bridge.access import BridgeAccess
from app.services.bridge.views import task_read


RELEASED = {'lease_id': None, 'lease_expires_at': None}


class TaskBase(BridgeAccess):
    """
    Transitions and representations of tasks.
    """

    async def read(self, task: AgentTask, reader: Optional[Principal] = None) -> TaskRead:
        """
        API representation for a reader.
        """

        public = await self.public_ids([task.requested_by_agent_id, task.assigned_agent_id])

        return task_read(task, public, reader)

    async def transition(
        self,
        task:     AgentTask,
        target:   TaskState,
        values:   Optional[Dict[str, Any]] = None,
        reason:   Optional[str] = None,
        lease_id: Optional[str] = None,
        sources:  Optional[Iterable[str]] = None,
        expired:  Optional[datetime] = None,
    ) -> AgentTask:
        """
        Move a task in the current transaction and record the event.

        Args:
            task: Task as read.
            target: New state (may equal the current one for a progress
                report, with explicit `sources`).
            values: Other columns to set.
            reason: Why (stored as `state_reason`).
            lease_id: Lease the change must still hold.
            sources: States the change applies from; the state read when
                omitted, checked against the state machine.
            expired: Only while the lease ran out before this time (sweeps).

        Returns:
            The task as stored.

        Raises:
            InvalidStateError: The state machine refuses the transition.
            ConflictError: Another change moved the task first.
        """

        previous = task.state

        if sources is None:
            ensure_move(task.id, previous, target)
            sources = (previous,)

        changes = {'state': target.value, 'updated_at': utc_now(), **(values or {})}

        if reason is not None or target.value != previous:
            changes['state_reason'] = reason

        if not await self.tasks.move(task.id, sources, changes, lease_id, expired):
            raise ConflictError(f'Task {task.id} changed meanwhile; read it again', details={'task_id': task.id})

        await self.session.refresh(task)
        await self.recorded(task, previous, reason)

        return task

    async def recorded(self, task: AgentTask, previous: Optional[str], reason: Optional[str] = None) -> None:
        """
        Record `task.updated` carrying the task.
        """

        row = await self.log.record(
            EventType.TASK_UPDATED,
            {'task_id': task.id, 'state': task.state, 'previous': previous, 'reason': reason},
            agent_id        = task.assigned_agent_id,
            conversation_id = task.conversation_id,
        )

        self.log.attach(row, {'task': (await self.read(task)).model_dump(mode='json')})

    @staticmethod
    def leased(task: AgentTask, lease_id: str) -> None:
        """
        Refuse a change that does not hold the task's live lease.

        Raises:
            InvalidStateError: The task is final, paused, queued or
                waiting for an approval.
            ConflictError: The lease is not the current one or ran out.
        """

        if task.state in {state.value for state in FINAL} or task.state not in {state.value for state in LEASED}:
            raise InvalidStateError(
                f'Task {task.id} is {task.state}',
                details = {'task_id': task.id, 'state': task.state, 'reason': task.state_reason},
            )

        expires = aware(task.lease_expires_at)

        if task.lease_id != lease_id or expires is None or expires <= utc_now():
            raise ConflictError('The lease is not current; claim the task again', details={'task_id': task.id, 'reason': 'stale_lease'})

    def lease_until(self, seconds: Optional[int]) -> datetime:
        """
        When a lease taken now ends.
        """

        return utc_now() + timedelta(seconds=seconds or self.runtime.settings.BRIDGE_LEASE_SECONDS)
