"""
The tab strip: reorder, duplicate, close and reopen.

Closing keeps a tab, its draft and its send history for reopening; past
`MAX_CLOSED_TABS` closed tabs, the oldest closed ones are deleted.
Positions of the open tabs are rewritten as 0..n-1 after every change.
"""

from datetime import datetime, timezone
from typing import List, Sequence

from app.core.exceptions import InvalidValueError
from app.core.repeater.limits import MAX_CLOSED_TABS
from app.models import RepeaterTab
from app.schemas.repeater import TabRead, TabSummary
from app.services.payloads import current_actor
from app.services.repeater.access import EVENT
from app.services.repeater.tab_service import RepeaterTabService


class RepeaterTabLayout(RepeaterTabService):
    """
    Order and lifecycle of a vault's tabs.
    """

    async def reorder(self, vault_id: int, ids: Sequence[int]) -> List[TabSummary]:
        """
        Put the open tabs in a new order.

        Args:
            vault_id: Owning vault.
            ids: Every open tab id, each once, in the new order.

        Returns:
            The open tabs in their new order.

        Raises:
            InvalidValueError: The ids are not exactly the open tabs.
        """

        await self.vaults.get(vault_id)

        current = {tab.id for tab in await self.tabs.open_tabs(vault_id)}
        given = list(ids)

        if len(given) != len(set(given)) or set(given) != current:
            raise InvalidValueError(
                'Give every open tab id of the workspace exactly once',
                details = {'missing': sorted(current - set(given)), 'unknown': sorted(set(given) - current)},
            )

        await self.tabs.set_order(given)
        await self.commit()

        tabs = await self.tabs.open_tabs(vault_id)

        for tab in tabs:
            await self.session.refresh(tab)

        await self.announce(EVENT, {'action': 'reordered', 'ids': given}, vault_id=vault_id)

        return await self.summaries(sorted(tabs, key=lambda tab: (tab.position, tab.id)))

    async def duplicate(self, vault_id: int, tab_id: int) -> TabRead:
        """
        Open a copy of a tab (draft, target, settings, note and source
        flow; not its send history) right after it.

        Raises:
            InvalidValueError: Too many open tabs.
        """

        tab = await self.owned(vault_id, tab_id)
        await self.ensure_room(vault_id)

        copy = await self.tabs.add(RepeaterTab(
            vault_id              = vault_id,
            name                  = f'{tab.name} copy'[:255] if tab.name else None,
            position              = await self.tabs.next_position(vault_id),
            source_flow_id        = tab.source_flow_id,
            actor                 = current_actor().value,
            raw                   = tab.raw,
            scheme                = tab.scheme,
            host                  = tab.host,
            port                  = tab.port,
            follow_redirects      = tab.follow_redirects,
            timeout               = tab.timeout,
            update_content_length = tab.update_content_length,
            note                  = tab.note,
        ))

        if tab.closed_at is None:
            await self.move(copy, tab.position + 1)

        await self.commit()
        await self.session.refresh(copy)
        await self.changed('duplicated', copy, {'source_tab_id': tab.id})

        return await self.read(copy)

    async def close(self, vault_id: int, tab_id: int) -> TabRead:
        """
        Close a tab; a send in flight is cancelled. Closing a closed tab
        changes nothing.
        """

        tab = await self.owned(vault_id, tab_id)

        if tab.closed_at is not None:
            return await self.read(tab)

        self.runtime.cancel(tab.id)

        tab = await self.tabs.update(tab, {'closed_at': datetime.now(timezone.utc)})
        await self.tabs.set_order([item.id for item in await self.tabs.open_tabs(vault_id)])

        dropped = await self.tabs.closed_beyond(vault_id, MAX_CLOSED_TABS)
        await self.tabs.delete_ids(dropped)

        await self.commit()
        await self.changed('closed', tab, {'dropped': dropped})

        return await self.read(tab)

    async def reopen(self, vault_id: int, tab_id: int) -> TabRead:
        """
        Reopen a closed tab at the end of the strip. Reopening an open tab
        changes nothing.

        Raises:
            InvalidValueError: Too many open tabs.
        """

        tab = await self.owned(vault_id, tab_id)

        if tab.closed_at is None:
            return await self.read(tab)

        await self.ensure_room(vault_id)

        tab = await self.tabs.update(tab, {'closed_at': None, 'position': await self.tabs.next_position(vault_id)})

        await self.commit()
        await self.changed('reopened', tab)

        return await self.read(tab)
