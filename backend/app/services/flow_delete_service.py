"""
Deleting chosen flows from a vault's history.

One transaction removes the flows, their annotations, their WebSocket
summaries and frames (cascade) and the source reference of attacks built
from them, then one `proxy.flows.deleted {vault_id, ids}` event is
announced when something was deleted. A flow linked to a finding is its
evidence: it is kept, and reported as kept, until it is unlinked.

An agent deletes flows only with the `http_evidence.delete` grant on
the vault (`docs/agents/permissions.md`), like a real prune or clearing
the history.
"""

from typing import List, Sequence

from sqlalchemy.ext.asyncio import AsyncSession

from app.core.events import EventBus
from app.core.agents.context import require
from app.core.agents.permissions import Action, Resource
from app.core.exceptions import InvalidStateError, NotFoundError
from app.repositories import FlowDeleteRepository
from app.schemas.proxy import FlowDeleteResult
from app.services.base import BaseService
from app.services.vault_service import VaultService


DELETED_EVENT = 'proxy.flows.deleted'


class FlowDeleteService(BaseService):
    """
    Delete one flow or a batch of flows of a vault.
    """

    def __init__(self, session: AsyncSession, bus: EventBus):
        super().__init__(session, bus)

        self.vaults = VaultService(session, bus)
        self.flows = FlowDeleteRepository(session)

    async def delete_one(self, vault_id: int, flow_id: int) -> FlowDeleteResult:
        """
        Delete one flow of a vault.

        Args:
            vault_id: Owning vault.
            flow_id: Flow to delete.

        Returns:
            The deleted id.

        Raises:
            NotFoundError: The vault does not exist or the flow is not in it.
            InvalidStateError: The flow is evidence of a finding.
            PermissionDeniedError: An agent without `http_evidence.delete`.
        """

        result = await self.delete(vault_id, [flow_id])

        if result.kept:
            raise InvalidStateError('This request is evidence of a finding. Unlink it from the finding first.')

        if not result.deleted:
            raise NotFoundError('Flow', flow_id)

        return result

    async def delete(self, vault_id: int, ids: Sequence[int]) -> FlowDeleteResult:
        """
        Delete the flows among `ids` that belong to the vault; other ids
        are ignored.

        Args:
            vault_id: Owning vault.
            ids: Requested flow ids.

        Returns:
            Number and ids of the deleted flows, and the ids kept as
            evidence.

        Raises:
            NotFoundError: The vault does not exist.
            PermissionDeniedError: An agent without `http_evidence.delete`.
        """

        require(Resource.HTTP_EVIDENCE, Action.DELETE, vault_id)

        await self.vaults.get(vault_id)

        requested = await self.flows.owned(vault_id, ids)
        kept = await self.flows.evidence(requested)
        owned: List[int] = [flow_id for flow_id in requested if flow_id not in set(kept)]
        deleted = await self.flows.delete(vault_id, owned)

        await self.commit()

        if deleted:
            await self.announce(DELETED_EVENT, {'vault_id': vault_id, 'ids': owned}, vault_id=vault_id)

        return FlowDeleteResult(deleted=deleted, ids=owned, kept=kept)
