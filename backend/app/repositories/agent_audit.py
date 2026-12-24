"""
Agent audit trail queries: newest first, filtered, paged by id, and
bounded by pruning the oldest rows.
"""

from dataclasses import dataclass
from datetime import datetime
from typing import List, Optional

from sqlalchemy import delete, func, select

from app.models import AgentAudit
from app.repositories.base import BaseRepository


@dataclass(frozen=True)
class AuditFilter:
    """
    Which audit rows to list.

    Attributes:
        agent_id: Only this agent.
        token_id: Only this token.
        outcome: Only this outcome (`ok`, `denied`, `error`).
        before_id: Rows older than this id (the next page).
        limit: Most rows returned.
    """

    agent_id:  Optional[int] = None
    token_id:  Optional[int] = None
    outcome:   Optional[str] = None
    before_id: Optional[int] = None
    limit:     int = 50


class AgentAuditRepository(BaseRepository[AgentAudit]):
    """
    Data access for audit rows.
    """

    model = AgentAudit

    async def page(self, where: AuditFilter) -> List[AgentAudit]:
        """
        Matching rows, newest first, one more than the limit (the caller
        uses the extra row to tell whether a next page exists).
        """

        conditions = []

        if where.agent_id is not None:
            conditions.append(AgentAudit.agent_id == where.agent_id)

        if where.token_id is not None:
            conditions.append(AgentAudit.token_id == where.token_id)

        if where.outcome is not None:
            conditions.append(AgentAudit.outcome == where.outcome)

        if where.before_id is not None:
            conditions.append(AgentAudit.id < where.before_id)

        return await self.all(
            select(AgentAudit).where(*conditions).order_by(AgentAudit.id.desc()).limit(where.limit + 1)
        )

    async def failures_since(self, agent_id: int, since: datetime) -> int:
        """
        Denied or failed operations of an agent since a time.
        """

        query = select(func.count()).select_from(AgentAudit).where(
            AgentAudit.agent_id == agent_id,
            AgentAudit.created_at >= since,
            AgentAudit.outcome != 'ok',
        )

        return int((await self.session.execute(query)).scalar_one())

    async def prune(self, keep: int, older_than: datetime) -> int:
        """
        Delete rows beyond the newest `keep`, and rows older than a time,
        in whole sealed blocks (`app.core.audit_chain`), so what is left
        still verifies.

        Returns:
            Number of rows deleted.
        """

        newest = (await self.session.execute(
            select(AgentAudit.id).order_by(AgentAudit.id.desc()).offset(keep).limit(1)
        )).scalar_one_or_none()

        condition = AgentAudit.created_at < older_than

        if newest is not None:
            condition = condition | (AgentAudit.id <= newest)

        candidate = (await self.session.execute(select(func.max(AgentAudit.id)).where(condition))).scalar_one_or_none()

        if candidate is None:
            return 0

        from app.services.agents.audit_seals import AuditSeals

        end = await AuditSeals(self.session).boundary(int(candidate))

        if end is None:
            return 0

        result = await self.session.execute(delete(AgentAudit).where(AgentAudit.id <= end))

        return int(result.rowcount or 0)
