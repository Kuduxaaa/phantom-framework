"""
Agent audit trail queries: newest first, filtered and paged by id.
"""

from dataclasses import dataclass
from typing import List, Optional

from sqlalchemy import select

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

