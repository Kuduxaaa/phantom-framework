"""
Message queries of the Agent Bridge.
"""

from datetime import datetime
from typing import List, Optional

from sqlalchemy import select, update

from app.models import AgentConversation, AgentMessage
from app.repositories.base import BaseRepository


class MessageRepository(BaseRepository[AgentMessage]):
    """
    Data access for messages.
    """

    model = AgentMessage

    async def by_key(self, conversation_id: int, sender_key: str, key: str) -> Optional[AgentMessage]:
        """
        The message a sender stored with an idempotency key.
        """

        query = select(AgentMessage).where(
            AgentMessage.conversation_id == conversation_id,
            AgentMessage.sender_key == sender_key,
            AgentMessage.idempotency_key == key,
        )

        return (await self.session.execute(query)).scalar_one_or_none()

    async def after_seq(self, conversation_id: int, after: int, limit: int) -> List[AgentMessage]:
        """
        Messages of a conversation after a sequence number, in order.
        """

        query = (
            select(AgentMessage)
            .where(AgentMessage.conversation_id == conversation_id, AgentMessage.seq > after)
            .order_by(AgentMessage.seq)
            .limit(limit)
        )

        return await self.all(query)

    async def queued_for(self, agent_id: int, limit: int) -> List[AgentMessage]:
        """
        Messages waiting for an agent: queued messages of others in its
        conversations, oldest first.
        """

        query = (
            select(AgentMessage)
            .join(AgentConversation, AgentConversation.id == AgentMessage.conversation_id)
            .where(
                AgentConversation.agent_id == agent_id,
                AgentMessage.delivery == 'queued',
                AgentMessage.sender_key != f'agent:{agent_id}',
            )
            .order_by(AgentMessage.id)
            .limit(limit)
        )

        return await self.all(query)

    async def deliver(self, message_ids: List[int], now: datetime) -> List[int]:
        """
        Mark queued messages delivered; ids already delivered or failed
        are left alone.

        Returns:
            The ids actually changed.
        """

        if not message_ids:
            return []

        result = await self.session.execute(
            update(AgentMessage)
            .where(AgentMessage.id.in_(message_ids), AgentMessage.delivery == 'queued', AgentMessage.streaming.is_(False))
            .values(delivery='delivered', delivered_at=now)
            .returning(AgentMessage.id)
            .execution_options(synchronize_session=False)
        )

        return sorted(int(row) for row in result.scalars().all())

    async def streaming(self) -> List[AgentMessage]:
        """
        Messages still being streamed.
        """

        return await self.list(AgentMessage.streaming.is_(True), order_by=(AgentMessage.id,))
