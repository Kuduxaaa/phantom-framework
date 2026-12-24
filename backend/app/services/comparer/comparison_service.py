"""
Comparisons: the working comparison, and saved ones listed, created,
read, changed and deleted.
"""

from typing import List, Optional

from app.core.comparer.limits import MAX_SAVED
from app.core.exceptions import InvalidStateError, InvalidValueError
from app.models import Comparison
from app.schemas.comparison import ComparisonCreate, ComparisonRead, ComparisonUpdate, WorkingUpdate
from app.services.comparer.access import ComparerAccess
from app.services.payloads import current_actor


SAVED_ONLY = ('title', 'pinned')


class ComparerService(ComparerAccess):
    """
    Comparison use cases, shared by REST and MCP.
    """

    async def list(self, limit: int = MAX_SAVED) -> List[ComparisonRead]:
        """
        A workspace's saved comparisons, pinned first, then newest change
        first.

        Raises:
            NotFoundError: The workspace does not exist.
        """

        await self.workspace.get()

        return await self.reads(await self.comparisons.saved_of(limit))

    async def get(self, comparison_id: int) -> ComparisonRead:
        """
        One comparison with its sides resolved.
        """

        return await self.read(await self.owned(comparison_id))

    async def working(self) -> Optional[ComparisonRead]:
        """
        The workspace's working comparison, or None before anything was
        placed.
        """

        await self.workspace.get()

        comparison = await self.comparisons.working()

        return await self.read(comparison) if comparison is not None else None

    async def save_working(self, payload: WorkingUpdate) -> ComparisonRead:
        """
        Set the working comparison's sides and options, creating it on
        first use.

        Raises:
            NotFoundError: The workspace or a newly placed flow is not found.
        """

        await self.workspace.get()

        comparison = await self.comparisons.working()
        changes = await self.side_changes(payload, payload.model_fields_set, comparison)
        changes['options'] = self.merged_options(comparison, payload.options)
        changes['actor'] = current_actor().value

        if comparison is None:
            comparison = await self.comparisons.add(Comparison(saved=False, **changes))
            action = 'created'
        else:
            comparison = await self.comparisons.update(comparison, changes)
            action = 'updated'

        await self.commit()
        await self.changed(comparison, action)

        return await self.read(comparison)

    async def create(self, payload: ComparisonCreate) -> ComparisonRead:
        """
        Save a named comparison.

        Raises:
            NotFoundError: The workspace or a flow is not found.
            InvalidValueError: The workspace keeps the most saved comparisons.
        """

        await self.workspace.get()

        if await self.comparisons.count_saved() >= MAX_SAVED:
            raise InvalidValueError(
                f'A workspace may keep at most {MAX_SAVED} saved comparisons; delete one first',
                details = {'limit': MAX_SAVED},
            )

        sides = await self.side_changes(payload, {'left_flow_id', 'right_flow_id'})

        comparison = await self.comparisons.add(Comparison(
            title    = payload.title,
            saved    = True,
            pinned   = payload.pinned,
            options  = payload.options.model_dump(),
            note     = payload.note or None,
            actor    = current_actor().value,
            **sides,
        ))

        await self.commit()
        await self.changed(comparison, 'created')

        return await self.read(comparison)

    async def update(self, comparison_id: int, payload: ComparisonUpdate) -> ComparisonRead:
        """
        Rename, pin, annotate, re-point or re-configure a comparison.

        Raises:
            NotFoundError: The comparison or a newly placed flow is not
                found.
            InvalidStateError: A title or pin is given for the working
                comparison (save it as a new comparison instead).
        """

        comparison = await self.owned(comparison_id)
        given = payload.model_fields_set

        if not comparison.saved and given & set(SAVED_ONLY):
            raise InvalidStateError(
                'The working comparison has no title or pin; save it as a new comparison instead',
                details = {'comparison_id': comparison_id},
            )

        changes = await self.side_changes(payload, given, comparison)

        if payload.options is not None:
            changes['options'] = self.merged_options(comparison, payload.options)

        for field in ('title', 'pinned'):
            if field in given and getattr(payload, field) is not None:
                changes[field] = getattr(payload, field)

        if 'note' in given:
            changes['note'] = payload.note or None

        if changes:
            changes['actor'] = current_actor().value
            comparison = await self.comparisons.update(comparison, changes)

        await self.commit()
        await self.changed(comparison, 'updated')

        return await self.read(comparison)

    async def delete(self, comparison_id: int) -> None:
        """
        Delete a comparison; its flows stay in history.
        """

        comparison = await self.owned(comparison_id)
        saved = bool(comparison.saved)

        await self.comparisons.delete(comparison)
        await self.commit()
        await self.deleted(comparison_id, saved)
