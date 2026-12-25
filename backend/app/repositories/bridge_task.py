"""
Task and approval queries of the Agent Bridge.

State changes are conditional updates (`move`): the row changes only
while it is still in one of the expected states (and, for an agent's
change, still holds its lease), so of two concurrent changes from the
same state exactly one succeeds.
"""

from dataclasses import dataclass
from datetime import datetime
from typing import Any, Dict, Iterable, List, Optional

from sqlalchemy import or_, select, update

from app.models import AgentApproval, AgentTask
from app.repositories.base import BaseRepository


@dataclass(frozen=True)
class TaskFilter:
    """
    Criteria of a task listing.

    Attributes:
        states: Only these states.
        conversation_id: Only tasks of a conversation.
        agent_id: Tasks assigned to this agent (or, with `unassigned`,
            not assigned yet).
        unassigned: Include unassigned tasks.
        limit: Page size.
    """
    states:          tuple = ()
    conversation_id: Optional[int] = None
    agent_id:        Optional[int] = None
    unassigned:      bool = False
    limit:           int = 50


class TaskRepository(BaseRepository[AgentTask]):
    """
    Data access for tasks.
    """

    model = AgentTask

    async def page(self, criteria: TaskFilter) -> List[AgentTask]:
        """
        Tasks of a workspace, newest first.
        """

        query = select(AgentTask)

        if criteria.states:
            query = query.where(AgentTask.state.in_(criteria.states))

        if criteria.conversation_id is not None:
            query = query.where(AgentTask.conversation_id == criteria.conversation_id)

        if criteria.agent_id is not None:
            mine = AgentTask.assigned_agent_id == criteria.agent_id
            query = query.where(or_(mine, AgentTask.assigned_agent_id.is_(None)) if criteria.unassigned else mine)

        return await self.all(query.order_by(AgentTask.id.desc()).limit(criteria.limit))

    async def move(
        self,
        task_id:        int,
        sources:        Iterable[str],
        values:         Dict[str, Any],
        lease_id:       Optional[str] = None,
        expired_before: Optional[datetime] = None,
    ) -> bool:
        """
        Change a task only while it is in one of some states (and holds a
        lease, and that lease ran out before a time, when given).

        Returns:
            Whether the row changed.
        """

        query = update(AgentTask).where(AgentTask.id == task_id, AgentTask.state.in_([str(state) for state in sources]))

        if lease_id is not None:
            query = query.where(AgentTask.lease_id == lease_id)

        if expired_before is not None:
            query = query.where(AgentTask.lease_expires_at < expired_before)

        result = await self.session.execute(query.values(**values).execution_options(synchronize_session=False))

        return result.rowcount == 1

    async def lease_expired(self, now: datetime) -> List[AgentTask]:
        """
        Delivered or running tasks whose lease has run out.
        """

        return await self.list(
            AgentTask.state.in_(('delivered', 'running')),
            AgentTask.lease_expires_at.is_not(None),
            AgentTask.lease_expires_at < now,
            order_by = (AgentTask.id,),
        )

    async def past_deadline(self, now: datetime, open_states: Iterable[str]) -> List[AgentTask]:
        """
        Open tasks past their deadline.
        """

        return await self.list(
            AgentTask.state.in_(list(open_states)),
            AgentTask.deadline_at.is_not(None),
            AgentTask.deadline_at < now,
            order_by = (AgentTask.id,),
        )

    async def in_states(self, states: Iterable[str], agent_ids: Optional[List[int]] = None) -> List[AgentTask]:
        """
        Tasks in some states, optionally of some agents.
        """

        conditions = [AgentTask.state.in_(list(states))]

        if agent_ids is not None:
            conditions.append(AgentTask.assigned_agent_id.in_(agent_ids))

        return await self.list(*conditions, order_by=(AgentTask.id,))


STANDING = 'always'


class ApprovalRepository(BaseRepository[AgentApproval]):
    """
    Data access for approvals.
    """

    model = AgentApproval

    async def page(self, states: tuple = (), agent_id: Optional[int] = None, limit: int = 50) -> List[AgentApproval]:
        """
        Approvals of a workspace, newest first.
        """

        query = select(AgentApproval)

        if states:
            query = query.where(AgentApproval.state.in_(states))

        if agent_id is not None:
            query = query.where(AgentApproval.requested_by_agent_id == agent_id)

        return await self.all(query.order_by(AgentApproval.id.desc()).limit(limit))

    async def pending_expired(self, now: datetime) -> List[AgentApproval]:
        """
        Pending approvals past their expiry.
        """

        return await self.list(AgentApproval.state == 'pending', AgentApproval.expires_at < now, order_by=(AgentApproval.id,))

    async def pending(self, agent_ids: Optional[List[int]] = None, task_id: Optional[int] = None) -> List[AgentApproval]:
        """
        Pending approvals of some agents or of one task.
        """

        conditions = [AgentApproval.state == 'pending']

        if agent_ids is not None:
            conditions.append(AgentApproval.requested_by_agent_id.in_(agent_ids))

        if task_id is not None:
            conditions.append(AgentApproval.task_id == task_id)

        return await self.list(*conditions, order_by=(AgentApproval.id,))

    async def decide(self, approval_id: int, values: Dict[str, Any]) -> bool:
        """
        Settle an approval only while it is pending.

        Returns:
            Whether the row changed.
        """

        result = await self.session.execute(
            update(AgentApproval)
            .where(AgentApproval.id == approval_id, AgentApproval.state == 'pending')
            .values(**values)
            .execution_options(synchronize_session=False)
        )

        return result.rowcount == 1

    async def standing(self, conversation_id: int, operation: Optional[str] = None) -> List[AgentApproval]:
        """
        Approvals the user gave for every later call of the same
        operation in a conversation, newest first.
        """

        conditions = [
            AgentApproval.conversation_id == conversation_id,
            AgentApproval.state == 'approved',
            AgentApproval.decided_by == STANDING,
        ]

        if operation is not None:
            conditions.append(AgentApproval.operation == operation)

        return await self.list(*conditions, order_by=(AgentApproval.id.desc(),))

    async def ask_again(self, conversation_id: int) -> int:
        """
        Turn a conversation's standing approvals back into single ones.

        Returns:
            How many changed.
        """

        result = await self.session.execute(
            update(AgentApproval)
            .where(AgentApproval.conversation_id == conversation_id, AgentApproval.decided_by == STANDING)
            .values(decided_by='user')
            .execution_options(synchronize_session=False)
        )

        return result.rowcount
