"""
Service base class.

A service implements one area of business logic. It owns the transaction
boundary of its use cases (commit), raises domain errors from
`app.core.exceptions`, and announces state changes on the event bus after
the transaction succeeds.
"""

from typing import Any, Dict, Optional

from sqlalchemy.ext.asyncio import AsyncSession

from app.core.events import EventBus
from app.core.exceptions import NotFoundError
from app.models import Vault


class BaseService:
    """
    Shared plumbing for services.

    Attributes:
        session: Database session of the current unit of work.
        bus: Event bus used to announce changes.
    """

    def __init__(self, session: AsyncSession, bus: EventBus):
        self.session = session
        self.bus = bus

    async def commit(self) -> None:
        """
        Commit the current unit of work.
        """

        await self.session.commit()

    async def ensure_vault(self, vault_id: int) -> None:
        """
        Raise when the vault does not exist, so a vault sub-resource never
        answers for a vault that is not there.

        Args:
            vault_id: Vault the request addresses.

        Raises:
            NotFoundError: If no vault has this id.
        """

        if await self.session.get(Vault, vault_id) is None:
            raise NotFoundError('Workspace', vault_id)

    async def announce(
        self,
        type:     str,
        data:     Dict[str, Any],
        vault_id: Optional[int] = None,
    ) -> None:
        """
        Publish a domain event.

        Args:
            type: Event name.
            data: JSON-serialisable payload.
            vault_id: Owning vault, if any.
        """

        await self.bus.emit(type, data, vault_id=vault_id)
