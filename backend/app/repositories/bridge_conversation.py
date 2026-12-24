"""
Conversation queries of the Agent Bridge.
"""

from dataclasses import dataclass
from typing import List, Optional

from sqlalchemy import or_, select, update

from app.models import AgentConversation
from app.repositories.base import BaseRepository


@dataclass(frozen=True)
class ConversationFilter:
    """
    Criteria of a conversation listing.

    Attributes:
        vault_id: Vault.
        agent_id: Only conversations with this agent (agents see theirs only).
        search: Words in the title.
        pinned: Only pinned (True) or unpinned (False).
        archived: Archived conversations instead of active ones.
        limit: Page size.
        offset: Rows skipped (the next page starts at `next_offset`).
    """

    vault_id:  int
    agent_id:  Optional[int] = None
    search:    Optional[str] = None
    pinned:    Optional[bool] = None
    archived:  bool = False
    limit:     int = 50
    offset:    int = 0


class ConversationRepository(BaseRepository[AgentConversation]):
    """
    Data access for conversations.
    """

    model = AgentConversation

    async def page(self, criteria: ConversationFilter) -> List[AgentConversation]:
        """
        Conversations of a vault: pinned first, then by last activity.
        """

        query = select(AgentConversation).where(AgentConversation.vault_id == criteria.vault_id, AgentConversation.team_run_id.is_(None), AgentConversation.scan_id.is_(None), AgentConversation.parent_id.is_(None))

        if criteria.agent_id is not None:
            query = query.where(AgentConversation.agent_id == criteria.agent_id)

        if criteria.archived:
            query = query.where(AgentConversation.archived_at.is_not(None))
        else:
            query = query.where(AgentConversation.archived_at.is_(None))

        if criteria.pinned is not None:
            query = query.where(AgentConversation.pinned.is_(criteria.pinned))

        for word in (criteria.search or '').split()[:8]:
            query = query.where(AgentConversation.title.ilike(f'%{word}%'))

        query = query.order_by(
            AgentConversation.pinned.desc(),
            AgentConversation.last_message_at.desc().nulls_last(),
            AgentConversation.id.desc(),
        ).offset(criteria.offset).limit(criteria.limit)

        return await self.all(query)

    async def next_seq(self, conversation_id: int) -> int:
        """
        Take the next message number of a conversation. The increment
        holds the conversation's row (the database's write lock on
        SQLite) until the transaction ends, so concurrent senders get
        consecutive numbers and a rolled back send leaves no gap.
        """

        result = await self.session.execute(
            update(AgentConversation)
            .where(AgentConversation.id == conversation_id)
            .values(last_seq=AgentConversation.last_seq + 1)
            .returning(AgentConversation.last_seq)
            .execution_options(synchronize_session=False)
        )

        return int(result.scalar_one())

    async def shared_of(self, agent_id: int, vault_ids: Optional[List[int]] = None) -> List[AgentConversation]:
        """
        An agent's active conversations that share the workspace context.
        """

        query = select(AgentConversation).where(
            AgentConversation.agent_id == agent_id,
            AgentConversation.archived_at.is_(None),
            AgentConversation.share_context.is_(True),
        )

        if vault_ids is not None:
            query = query.where(AgentConversation.vault_id.in_(vault_ids))

        return await self.all(query)

    async def of_agents(self, agent_ids: List[int]) -> List[AgentConversation]:
        """
        Every conversation with one of some agents.
        """

        if not agent_ids:
            return []

        return await self.all(select(AgentConversation).where(or_(*(AgentConversation.agent_id == agent for agent in agent_ids))))
