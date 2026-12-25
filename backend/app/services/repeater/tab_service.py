"""
Repeater tabs: list, create, read, change and delete.
"""

from typing import Any, Dict, List, Set

from app.core.exceptions import InvalidStateError, InvalidValueError
from app.core.repeater.limits import DEFAULT_CLOSED_LIST, MAX_OPEN_TABS
from app.models import RepeaterTab
from app.schemas.repeater import TabCreate, TabRead, TabSummary, TabUpdate
from app.services.intruder.flow_template import request_text
from app.services.payloads import current_actor
from app.services.proxy_service import ProxyService
from app.services.session_profile_service import SessionProfileService
from app.services.repeater.access import EVENT, RepeaterAccess


DRAFT_FIELDS = ('raw', 'scheme', 'host', 'port')

CLEARABLE = frozenset({'name', 'host', 'port', 'note'})


def draft_changes(payload: Any, given: Set[str], fields: tuple = DRAFT_FIELDS) -> Dict[str, Any]:
    """
    Column changes from the fields a request set.

    An explicit null clears a clearable field and is ignored for the
    others; hosts are stored lower-case without brackets.

    Args:
        payload: Request schema.
        given: Fields the request set.
        fields: Fields to take.

    Returns:
        Column values.
    """

    changes: Dict[str, Any] = {}

    for field in fields:
        if field not in given:
            continue

        value = getattr(payload, field)

        if value is None and field not in CLEARABLE:
            continue

        changes[field] = value.strip('[]').lower() if field == 'host' and value else value

    return changes


class RepeaterTabService(RepeaterAccess):
    """
    Tab lookups and changes.
    """

    async def list(self, closed: bool = False, limit: int = DEFAULT_CLOSED_LIST) -> List[TabSummary]:
        """
        A workspace's open tabs in order, or its recently closed tabs.

        Args:
            closed: List closed tabs, most recently closed first.
            limit: Most closed tabs returned.

        Returns:
            Tab summaries.
        """

        await self.workspace.get()

        tabs = await self.tabs.closed_tabs(limit) if closed else await self.tabs.open_tabs()

        return await self.summaries(tabs)

    async def get(self, tab_id: int) -> TabRead:
        """
        One tab with its draft and settings.
        """

        return await self.read(await self.owned(tab_id))

    async def ensure_room(self) -> None:
        """
        Refuse a new open tab past the bound.

        Raises:
            InvalidValueError: The workspace has the most open tabs allowed.
        """

        if await self.tabs.count_open() >= MAX_OPEN_TABS:
            raise InvalidValueError(
                f'A workspace may keep at most {MAX_OPEN_TABS} open Repeater tabs; close or delete one first',
                details = {'limit': MAX_OPEN_TABS},
            )

    async def create(self, payload: TabCreate) -> TabRead:
        """
        Open a new tab, empty, from a flow in history or from raw text.

        Raises:
            NotFoundError: The workspace or the flow is not found.
            InvalidValueError: Too many open tabs, or the flow's request
                body is cut short or not UTF-8 text.
        """

        await self.workspace.get()
        await self.ensure_room()

        values: Dict[str, Any] = {'raw': '', 'scheme': 'https', 'host': None, 'port': None}

        if payload.flow_id is not None:
            flow = await ProxyService(self.session, self.bus).owned(payload.flow_id)
            values = {'raw': request_text(flow, own_version=True), 'scheme': flow.scheme, 'host': flow.host, 'port': flow.port}

        values.update(draft_changes(payload, payload.model_fields_set))

        tab = await self.tabs.add(RepeaterTab(
            name                  = payload.name,
            position              = await self.tabs.next_position(),
            source_flow_id        = payload.flow_id,
            actor                 = current_actor().value,
            follow_redirects      = payload.settings.follow_redirects,
            timeout               = payload.settings.timeout,
            update_content_length = payload.settings.update_content_length,
            note                  = payload.note,
            **values,
        ))

        await self.commit()
        await self.changed('created', tab)

        return await self.read(tab)

    async def update(self, tab_id: int, payload: TabUpdate) -> TabRead:
        """
        Rename a tab, change its draft, settings or note, or move it.

        Raises:
            InvalidStateError: A closed tab is moved.
        """

        tab = await self.owned(tab_id)
        given = payload.model_fields_set
        changes = draft_changes(payload, given, ('name', 'note', *DRAFT_FIELDS))

        if payload.settings is not None:
            changes.update(payload.settings.model_dump(exclude_none=True))

        if 'session_profile_id' in given:
            if payload.session_profile_id is not None:
                await SessionProfileService(self.session, self.bus, self.runtime.settings).owned(payload.session_profile_id)

            changes['session_profile_id'] = payload.session_profile_id

        if changes:
            tab = await self.tabs.update(tab, changes)

        if payload.position is not None:
            await self.move(tab, payload.position)

        await self.commit()
        await self.session.refresh(tab)
        await self.changed('updated', tab)

        return await self.read(tab)

    async def move(self, tab: RepeaterTab, position: int) -> None:
        """
        Move an open tab to an index among the open tabs.

        Raises:
            InvalidStateError: The tab is closed.
        """

        if tab.closed_at is not None:
            raise InvalidStateError('Reopen the tab before moving it', details={'tab_id': tab.id})

        ids = [item.id for item in await self.tabs.open_tabs() if item.id != tab.id]
        ids.insert(min(position, len(ids)), tab.id)

        await self.tabs.set_order(ids)

    async def delete(self, tab_id: int) -> None:
        """
        Delete a tab and its send history; a send in flight is cancelled.
        The flows it recorded stay in history.
        """

        tab = await self.owned(tab_id)
        self.runtime.cancel(tab.id)

        await self.tabs.delete(tab)
        await self.tabs.set_order([item.id for item in await self.tabs.open_tabs()])
        await self.commit()

        await self.announce(EVENT, {'action': 'deleted', 'tab': {'id': tab_id}})
