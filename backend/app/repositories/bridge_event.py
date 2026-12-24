"""
The Bridge event log and the persisted workspace contexts.
"""

from datetime import datetime
from typing import List, Optional

from sqlalchemy import delete, func, or_, select

from app.models import AgentEvent, WorkspaceContextRecord
from app.repositories.base import BaseRepository


class EventRepository(BaseRepository[AgentEvent]):
    """
    Data access for stored Bridge events.
    """

    model = AgentEvent

    async def after(
        self,
        cursor:    int,
        limit:     int,
        agent_id:  Optional[int] = None,
    ) -> List[AgentEvent]:
        """
        Events after a cursor, in order. With an agent, only events that
        concern it.

        Args:
            cursor: Last id the reader has.
            limit: Most events returned.
            agent_id: Reading agent; None for the user (every event).

        Returns:
            Events in id order.
        """

        query = select(AgentEvent).where(AgentEvent.id > cursor)

        if agent_id is not None:
            query = query.where(AgentEvent.agent_id == agent_id)

        return await self.all(query.order_by(AgentEvent.id).limit(limit))

    async def head(self) -> int:
        """
        The newest event id, 0 when the log is empty.
        """

        return int((await self.session.execute(select(func.max(AgentEvent.id)))).scalar_one() or 0)

    async def oldest(self) -> int:
        """
        The oldest kept event id, 0 when the log is empty.
        """

        return int((await self.session.execute(select(func.min(AgentEvent.id)))).scalar_one() or 0)

    async def prune(self, keep: int, before: datetime) -> int:
        """
        Delete events beyond the newest `keep` and events older than a
        time; the newest event is always kept, so the cursor never
        moves back.

        Returns:
            Rows deleted.
        """

        head = await self.head()
        floor = head - keep

        result = await self.session.execute(
            delete(AgentEvent)
            .where(AgentEvent.id < head, or_(AgentEvent.id <= floor, AgentEvent.created_at < before))
            .execution_options(synchronize_session=False)
        )

        return int(result.rowcount or 0)


class WorkspaceContextRepository(BaseRepository[WorkspaceContextRecord]):
    """
    Data access for the persisted workspace contexts.
    """

    model = WorkspaceContextRecord

    async def of_workspace(self) -> Optional[WorkspaceContextRecord]:
        """
        The last context of a workspace.
        """

        query = select(WorkspaceContextRecord)

        return (await self.session.execute(query)).scalar_one_or_none()

    async def latest(self) -> Optional[WorkspaceContextRecord]:
        """
        The most recently published context, optionally among some workspace.
        """

        query = select(WorkspaceContextRecord)

        query = query.order_by(WorkspaceContextRecord.published_at.desc().nulls_last(), WorkspaceContextRecord.id.desc()).limit(1)

        return (await self.session.execute(query)).scalar_one_or_none()
