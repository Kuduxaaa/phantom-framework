"""
Repeater tab tools: list, read, open, change, close and reopen tabs
(sending is in `repeater_sends`).

Tabs are recorded with actor `agent`. Drafts go through the MCP
redaction policy. An agent edits a draft as returned by
repeater_tab_get: masked values it leaves unchanged are put back to the
stored originals before saving, and a draft that would still send a
placeholder is refused. Deleting, duplicating and reordering tabs are
left to the user's interface.
"""

from typing import Annotated, Any, Dict, Literal, Optional

from pydantic import Field

from app.core.agents.permissions import Action, Resource
from app.core.repeater.limits import DEFAULT_CLOSED_LIST, MAX_CLOSED_LIST, MAX_TIMEOUT, MIN_TIMEOUT
from app.mcp.disclosure import RevealSecrets
from app.mcp.toolkit import Toolkit
from app.mcp.tools.params import FlowId, TabId, TextArgument
from app.mcp.tools.repeater_views import draft_host, refuse_masked_raw, refuse_moved_draft, restore_raw, tab_result
from app.schemas.repeater import TabCreate, TabSettings, TabSettingsUpdate, TabUpdate
from app.services.intruder.flow_template import request_text


Raw = Annotated[TextArgument, Field(description=(
    'Raw HTTP/1.1 request: request line, headers, blank line, body. The target is an absolute URL in the '
    'request line, or host/port, or the Host header. A request line ending in HTTP/2 is sent over HTTP/2.'
))]

Scheme = Annotated[Optional[Literal['http', 'https']], Field(description='Target scheme.')]

Host = Annotated[Optional[str], Field(description='Target host; omit to use the Host header.', max_length=255)]

Port = Annotated[Optional[int], Field(ge=1, le=65535, description='Target port (default: the scheme\'s).')]


def register(toolkit: Toolkit) -> None:
    """
    Register the Repeater tools.

    Args:
        toolkit: Tool registry bound to the runtime.
    """

    @toolkit.tool('repeater_tab_list', requires=(Resource.WORKSPACE, Action.READ), read_only=True)
    async def repeater_tab_list(
        closed:   Annotated[bool, Field(description='List recently closed tabs instead of open ones.')] = False,
        limit:    Annotated[int, Field(ge=1, le=MAX_CLOSED_LIST, description='Most closed tabs returned.')] = DEFAULT_CLOSED_LIST,
    ) -> Dict[str, Any]:
        """
        The workspace's Repeater tabs in strip order (or the recently closed ones), with each tab's latest send.

        Returns:
            {tabs: [{id, name, position, request_line, scheme, host, port,
            note, sending, send_count, last_send, ...}], redacted}.
        """

        disclosure = await toolkit.disclosure()

        async with toolkit.services() as services:
            tabs = await services.repeater.tabs.list(closed, limit)

        return {'tabs': [tab_result(tab, disclosure) for tab in tabs], **disclosure.marker}

    @toolkit.tool('repeater_tab_get', requires=(Resource.WORKSPACE, Action.READ), read_only=True)
    async def repeater_tab_get(tab_id: TabId, reveal_secrets: RevealSecrets = None) -> Dict[str, Any]:
        """
        One Repeater tab with its draft request, target and settings.

        Returns:
            The tab with `raw` (redacted by policy) and `settings`.
        """

        disclosure = await toolkit.disclosure(reveal_secrets)

        async with toolkit.services() as services:
            tab = await services.repeater.tabs.get(tab_id)

        return tab_result(tab, disclosure)

    @toolkit.tool('repeater_tab_create', requires=(Resource.WORKSPACE, Action.CREATE))
    async def repeater_tab_create(
        flow_id:               Annotated[Optional[FlowId], Field(description='Open the stored (unmasked) request of this flow.')] = None,
        raw:                   Raw = None,
        scheme:                Scheme = None,
        host:                  Host = None,
        port:                  Port = None,
        name:                  Annotated[Optional[str], Field(description='Tab name.', max_length=255)] = None,
        note:                  Annotated[Optional[str], Field(description='Tab note.', max_length=4000)] = None,
        follow_redirects:      Annotated[bool, Field(description='Follow up to 5 redirects, each hop scope-checked.')] = False,
        timeout:               Annotated[int, Field(ge=MIN_TIMEOUT, le=MAX_TIMEOUT, description='Seconds to wait for the response.')] = 30,
        update_content_length: Annotated[bool, Field(description='Recompute Content-Length from the body.')] = True,
    ) -> Dict[str, Any]:
        """
        Open a Repeater tab from a flow in history (flow_id), from a raw request, or empty.

        Nothing is sent until repeater_send. With flow_id and raw, masked
        values in raw copied from flow_get are restored from the flow.
        Fails with "invalid_value" when masked placeholders remain, the
        flow body is cut short or binary, or 200 tabs are open.

        Returns:
            The tab (redacted by policy).
        """

        disclosure = await toolkit.disclosure()

        async with toolkit.services() as services:
            if flow_id is not None:
                flow = await services.proxy.owned(flow_id)
                stored = request_text(flow, own_version=True)

                if raw is not None:
                    raw = restore_raw(raw, stored)

                if not disclosure.reveal:
                    kept = stored if raw is None else raw
                    refuse_moved_draft(stored, flow.host, kept, draft_host(kept, scheme or flow.scheme, host or flow.host, port or flow.port))

            if not disclosure.reveal:
                refuse_masked_raw(raw)

            fields = {'raw': raw, 'scheme': scheme, 'host': host, 'port': port, 'name': name, 'note': note}

            payload = TabCreate(
                flow_id  = flow_id,
                settings = TabSettings(follow_redirects=follow_redirects, timeout=timeout, update_content_length=update_content_length),
                **{key: value for key, value in fields.items() if value is not None},
            )

            tab = await services.repeater.tabs.create(payload)

        return tab_result(tab, disclosure)

    @toolkit.tool('repeater_tab_update', requires=(Resource.WORKSPACE, Action.UPDATE))
    async def repeater_tab_update(
        tab_id:                TabId,
        raw:                   Raw = None,
        scheme:                Scheme = None,
        host:                  Host = None,
        port:                  Port = None,
        name:                  Annotated[Optional[str], Field(description='New tab name.', max_length=255)] = None,
        note:                  Annotated[Optional[str], Field(description='New tab note.', max_length=4000)] = None,
        follow_redirects:      Annotated[Optional[bool], Field(description='Follow redirects.')] = None,
        timeout:               Annotated[Optional[int], Field(ge=MIN_TIMEOUT, le=MAX_TIMEOUT, description='Seconds to wait.')] = None,
        update_content_length: Annotated[Optional[bool], Field(description='Recompute Content-Length.')] = None,
        closed:                Annotated[Optional[bool], Field(description='true closes the tab (kept for reopening), false reopens it.')] = None,
    ) -> Dict[str, Any]:
        """
        Change a Repeater tab's draft, target, settings, name or note, or close / reopen it.

        Edit `raw` as returned by repeater_tab_get: masked values left
        unchanged are restored to the stored originals. Fails with
        "invalid_value" when masked placeholders would remain.

        Returns:
            The tab (redacted by policy).
        """

        disclosure = await toolkit.disclosure()

        async with toolkit.services() as services:
            tabs = services.repeater.tabs

            current = await tabs.get(tab_id)

            if raw is not None:
                raw = restore_raw(raw, current.raw)

                if not disclosure.reveal:
                    refuse_masked_raw(raw)

            if not disclosure.reveal:
                kept = current.raw if raw is None else raw

                refuse_moved_draft(
                    current.raw,
                    draft_host(current.raw, current.scheme, current.host, current.port),
                    kept,
                    draft_host(kept, scheme or current.scheme, host or current.host, port or current.port),
                )

            fields = {'raw': raw, 'scheme': scheme, 'host': host, 'port': port, 'name': name, 'note': note}
            settings = TabSettingsUpdate(follow_redirects=follow_redirects, timeout=timeout, update_content_length=update_content_length)
            changes = {key: value for key, value in fields.items() if value is not None}

            if changes or settings.model_dump(exclude_none=True):
                tab = await tabs.update(tab_id, TabUpdate(settings=settings, **changes))

            else:
                tab = await tabs.get(tab_id)

            if closed is True:
                tab = await tabs.close(tab_id)

            if closed is False:
                tab = await tabs.reopen(tab_id)

        return tab_result(tab, disclosure)
