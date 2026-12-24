"""
Shared lookups, representations and events of the comparison service.
"""

from typing import Any, Dict, List, Optional, Set

from sqlalchemy.ext.asyncio import AsyncSession

from app.core.events import EventBus
from app.core.exceptions import NotFoundError
from app.models import Comparison
from app.repositories import ComparisonRepository
from app.schemas.comparison import ComparisonOptions, ComparisonRead
from app.services.base import BaseService
from app.services.comparer.views import comparison_read, flow_ref, options_of
from app.services.workspace_service import WorkspaceService


UPDATED_EVENT = 'comparison.updated'

DELETED_EVENT = 'comparison.deleted'

SIDES = ('left', 'right')


class ComparerAccess(BaseService):
    """
    Base of the comparison service: ownership, flow references, reads
    and events.

    Attributes:
        comparisons: Comparison repository.
        workspace: Workspace service.
    """

    def __init__(self, session: AsyncSession, bus: EventBus):
        super().__init__(session, bus)

        self.comparisons = ComparisonRepository(session)
        self.workspace = WorkspaceService(session, bus)

    async def owned(self, comparison_id: int) -> Comparison:
        """
        A comparison of a workspace.

        Raises:
            NotFoundError: It does not exist.
        """

        comparison = await self.comparisons.get(comparison_id)

        if comparison is None:
            raise NotFoundError('Comparison', comparison_id)

        return comparison

    async def reads(self, comparisons: List[Comparison]) -> List[ComparisonRead]:
        """
        Comparisons with their sides resolved, the flows read in one
        query.
        """

        if not comparisons:
            return []

        ids = [flow_id for item in comparisons for flow_id in (item.left_flow_id, item.right_flow_id) if flow_id is not None]
        flows = await self.comparisons.flows(ids)

        return [comparison_read(item, flows) for item in comparisons]

    async def read(self, comparison: Comparison) -> ComparisonRead:
        """
        One comparison with its sides resolved.
        """

        return (await self.reads([comparison]))[0]

    async def side_changes(self, payload: Any, given: Set[str], current: Optional[Comparison] = None) -> Dict[str, Any]:
        """
        Column changes for the sides a request set.

        A side set to a new flow must name a flow of the workspace and keeps
        a reference of it; a side set to the flow it already holds is
        unchanged, even when that flow is gone; null empties it.

        Args:
            payload: Request schema with `left_flow_id` / `right_flow_id`.
            given: Fields the request set.
            current: The comparison being changed, if any.

        Returns:
            Column values.

        Raises:
            NotFoundError: A new flow is not in the workspace's history.
        """

        wanted = {name: getattr(payload, f'{name}_flow_id') for name in SIDES if f'{name}_flow_id' in given}
        held = {name: getattr(current, f'{name}_flow_id') if current is not None else None for name in SIDES}
        fresh = [flow_id for name, flow_id in wanted.items() if flow_id is not None and flow_id != held[name]]
        flows = await self.comparisons.flows(fresh)
        changes: Dict[str, Any] = {}

        for name, flow_id in wanted.items():
            if flow_id is not None and flow_id == held[name]:
                continue

            if flow_id is not None and flow_id not in flows:
                raise NotFoundError('Flow', flow_id)

            changes[f'{name}_flow_id'] = flow_id
            changes[f'{name}_ref'] = flow_ref(flows[flow_id]) if flow_id is not None else None

        return changes

    @staticmethod
    def merged_options(comparison: Optional[Comparison], options: Optional[ComparisonOptions]) -> Dict[str, Any]:
        """
        Stored options with the fields a request set applied.
        """

        base = options_of(comparison) if comparison is not None else ComparisonOptions()

        if options is None:
            return base.model_dump()

        return base.model_copy(update=options.model_dump(include=options.model_fields_set)).model_dump()

    async def changed(self, comparison: Comparison, action: str) -> None:
        """
        Announce a created or changed comparison (ids only, no text).
        """

        data = {'action': action, 'comparison': {'id': comparison.id, 'saved': bool(comparison.saved)}}

        await self.announce(UPDATED_EVENT, data)

    async def deleted(self, comparison_id: int, saved: bool) -> None:
        """
        Announce a deleted comparison.
        """

        await self.announce(DELETED_EVENT, {'id': comparison_id, 'saved': saved})
