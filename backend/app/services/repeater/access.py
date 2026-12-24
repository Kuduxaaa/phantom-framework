"""
Shared lookups, representations and events of the Repeater services.
"""

from typing import Any, Dict, List, Optional

from sqlalchemy.ext.asyncio import AsyncSession

from app.core.events import EventBus
from app.core.exceptions import NotFoundError
from app.models import RepeaterSend, RepeaterTab
from app.repositories import RepeaterSendRepository, RepeaterTabRepository
from app.runtime.repeater import RepeaterRuntime
from app.schemas.repeater import TabRead, TabSummary
from app.services.base import BaseService
from app.services.repeater.views import send_summary, tab_read, tab_summary
from app.services.workspace_service import WorkspaceService


EVENT = 'repeater.updated'

SENT_EVENT = 'repeater.sent'


class RepeaterAccess(BaseService):
    """
    Base of the Repeater services: ownership checks, summaries and
    events.

    Attributes:
        runtime: Sends in flight.
        tabs: Tab repository.
        sends: Send repository.
        workspace: Workspace service.
    """

    def __init__(self, session: AsyncSession, bus: EventBus, runtime: RepeaterRuntime):
        super().__init__(session, bus)

        self.runtime = runtime
        self.tabs = RepeaterTabRepository(session)
        self.sends = RepeaterSendRepository(session)
        self.workspace = WorkspaceService(session, bus)

    async def owned(self, tab_id: int) -> RepeaterTab:
        """
        A tab of a workspace.

        Raises:
            NotFoundError: It does not exist.
        """

        tab = await self.tabs.get(tab_id)

        if tab is None:
            raise NotFoundError('Repeater tab', tab_id)

        return tab

    async def owned_send(self, tab_id: int, send_id: int) -> RepeaterSend:
        """
        A send of a tab of a workspace.

        Raises:
            NotFoundError: The tab or the send is not found there.
        """

        tab = await self.owned(tab_id)
        send = await self.sends.get(send_id)

        if send is None or send.tab_id != tab.id:
            raise NotFoundError('Repeater send', send_id)

        return send

    async def summaries(self, tabs: List[RepeaterTab]) -> List[TabSummary]:
        """
        Summaries of tabs with their newest send and send count, read in
        two queries.
        """

        ids = [tab.id for tab in tabs]
        latest = await self.sends.latest(ids)
        counts = await self.sends.counts(ids)

        return [tab_summary(tab, self.runtime.sending(tab.id), latest.get(tab.id), counts.get(tab.id, 0)) for tab in tabs]

    async def summary(self, tab: RepeaterTab) -> TabSummary:
        """
        Summary of one tab.
        """

        return (await self.summaries([tab]))[0]

    async def read(self, tab: RepeaterTab) -> TabRead:
        """
        One tab with its draft and settings.
        """

        return tab_read(await self.summary(tab), tab)

    async def changed(self, action: str, tab: RepeaterTab, extra: Optional[Dict[str, Any]] = None) -> None:
        """
        Announce a change to a tab (summary only, no draft text).
        """

        data = {'action': action, 'tab': (await self.summary(tab)).model_dump(mode='json'), **(extra or {})}

        await self.announce(EVENT, data)

    async def sent(self, tab: RepeaterTab, send: RepeaterSend) -> None:
        """
        Announce a finished send.
        """

        data = {'tab_id': tab.id, 'send': send_summary(send).model_dump(mode='json')}

        await self.announce(SENT_EVENT, data)
