"""
A tab's send history: pages, single sends, notes and restoring a
revision as the draft.
"""

from typing import Optional

from app.core.repeater import changes
from app.core.repeater.limits import DEFAULT_SEND_PAGE
from app.schemas.repeater import SendPage, SendRead, SendUpdate, TabRead
from app.services.repeater.access import RepeaterAccess
from app.services.repeater.views import send_read, send_summary


class RepeaterHistoryService(RepeaterAccess):
    """
    Sends of a tab.
    """

    async def page(self, vault_id: int, tab_id: int, before_id: Optional[int] = None, limit: int = DEFAULT_SEND_PAGE) -> SendPage:
        """
        A page of a tab's sends, newest first.

        Args:
            vault_id: Owning vault.
            tab_id: Owning tab.
            before_id: Only sends with a smaller id (`next_before_id`).
            limit: Page size.

        Returns:
            SendPage.
        """

        tab = await self.owned(vault_id, tab_id)
        rows = await self.sends.page(tab.id, before_id, limit + 1)
        sends = rows[:limit]
        items = [send_summary(send) for send in sends]

        for item, send, earlier in zip(items, rows, rows[1:]):
            item.changes = changes(earlier.raw or '', send.raw or '')

        return SendPage(
            tab_id         = tab.id,
            items          = items,
            next_before_id = sends[-1].id if len(rows) > limit else None,
        )

    async def get(self, vault_id: int, tab_id: int, send_id: int) -> SendRead:
        """
        One send with the request revision it sent.
        """

        return send_read(await self.owned_send(vault_id, tab_id, send_id))

    async def update(self, vault_id: int, tab_id: int, send_id: int, payload: SendUpdate) -> SendRead:
        """
        Set or clear the note of a send.
        """

        send = await self.owned_send(vault_id, tab_id, send_id)

        send = await self.sends.update(send, {'note': payload.note})
        await self.commit()

        tab = await self.owned(vault_id, tab_id)
        await self.changed('send_updated', tab, {'send': send_summary(send).model_dump(mode='json')})

        return send_read(send)

    async def restore(self, vault_id: int, tab_id: int, send_id: int) -> TabRead:
        """
        Make a send's request revision (text and target) the tab's draft.
        Settings are kept.
        """

        send = await self.owned_send(vault_id, tab_id, send_id)
        tab = await self.owned(vault_id, tab_id)

        tab = await self.tabs.update(tab, {'raw': send.raw, 'scheme': send.scheme, 'host': send.host, 'port': send.port})
        await self.commit()

        await self.changed('restored', tab, {'send_id': send.id})

        return await self.read(tab)
