"""
Personal access token queries.
"""

from typing import List, Optional

from sqlalchemy import select

from app.models import AgentToken
from app.repositories.base import BaseRepository


class AgentTokenRepository(BaseRepository[AgentToken]):
    """
    Data access for tokens.
    """

    model = AgentToken

    async def by_lookup(self, lookup: str) -> Optional[AgentToken]:
        """
        The personal access token with a lookup, revoked or not (a
        provider's internal token never authenticates).
        """

        query = select(AgentToken).where(AgentToken.lookup == lookup, AgentToken.purpose == 'pat')

        return (await self.session.execute(query)).scalar_one_or_none()

    async def newest_first(self, purpose: Optional[str] = 'pat') -> List[AgentToken]:
        """
        Every token of a purpose (`pat` by default, None for all),
        active ones first, newest first.
        """

        query = select(AgentToken).order_by(AgentToken.revoked_at.is_not(None), AgentToken.id.desc())

        if purpose is not None:
            query = query.where(AgentToken.purpose == purpose)

        return await self.all(query)
