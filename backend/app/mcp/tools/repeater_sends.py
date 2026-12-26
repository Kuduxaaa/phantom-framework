"""
Repeater send tools: send a tab and read its send history.

Sends are recorded with actor `agent` and follow the workspace scope and
Host header checks; they never reach the workstation's own settings,
retention or MCP endpoints. A raw request passed to repeater_send
replaces the draft first, with masked values it left unchanged restored
to the stored originals; a placeholder is never sent. Requests and
responses go through the MCP redaction policy.
"""

from typing import Annotated, Any, Dict, Optional

from pydantic import Field

from app.core.agents.permissions import Action, Resource
from app.core.repeater.limits import DEFAULT_SEND_PAGE, MAX_SEND_PAGE
from app.mcp.disclosure import RevealSecrets
from app.mcp.toolkit import Toolkit
from app.mcp.tools.flow_views import BODY_CHARS, flow_result
from app.mcp.tools.params import BodyChars, TabId, TextArgument
from app.mcp.tools.repeater_views import draft_host, refuse_masked_raw, refuse_moved_draft, restore_raw, send_record, tab_result
from app.schemas.repeater import SendRequest


def register(toolkit: Toolkit) -> None:
    """
    Register the Repeater send tools.

    Args:
        toolkit: Tool registry bound to the runtime.
    """

    @toolkit.tool('repeater_send', requires=(Resource.TESTING, Action.EXECUTE), open_world=True)
    async def repeater_send(
        tab_id:         TabId,
        raw:            Annotated[TextArgument, Field(description='Replace the draft first (masked values are restored); omit to send the draft as is.')] = None,
        max_body_chars: BodyChars = BODY_CHARS,
        reveal_secrets: RevealSecrets = None,
    ) -> Dict[str, Any]:
        """
        Send a Repeater tab's draft and record it in the tab's history and the workspace's HTTP history.

        Network failures are reported in the send's `error` and the flow,
        not as a tool error. Fails with "out_of_scope" when the target or
        the Host header is out of scope (nothing is sent), "invalid_state"
        when the tab is closed or already sending, "invalid_value" for a
        malformed request or remaining masked placeholders, and
        "permission_denied" for the workstation's own settings or MCP
        endpoints.

        Returns:
            {send: {id, status, method, url, status_code, duration_ms,
            error, ...}, flow: the recorded flow like flow_get, tab, redacted}.
        """

        disclosure = await toolkit.disclosure(reveal_secrets)

        async with toolkit.services() as services:
            payload = None

            if raw is not None:
                current = await services.repeater.tabs.get(tab_id)
                raw = restore_raw(raw, current.raw)

                if not disclosure.reveal:
                    refuse_masked_raw(raw)

                    refuse_moved_draft(
                        current.raw,
                        draft_host(current.raw, current.scheme, current.host, current.port),
                        raw,
                        draft_host(raw, current.scheme, current.host, current.port),
                    )

                payload = SendRequest(raw=raw)

            result = await services.repeater.sender.send(tab_id, payload)

        return {
            'send': send_record(result.send.model_dump(mode='json'), disclosure.reveal),
            'flow': flow_result(result.flow, disclosure, max_body_chars) if result.flow is not None else None,
            'tab':  tab_result(result.tab, disclosure),
            **disclosure.marker,
        }

    @toolkit.tool('repeater_sends_list', requires=(Resource.HTTP_EVIDENCE, Action.READ), read_only=True)
    async def repeater_sends_list(
        tab_id:    TabId,
        before_id: Annotated[Optional[int], Field(description='Cursor: only sends with a smaller id (use next_before_id).')] = None,
        limit:     Annotated[int, Field(ge=1, le=MAX_SEND_PAGE, description='Page size.')] = DEFAULT_SEND_PAGE,
    ) -> Dict[str, Any]:
        """
        A Repeater tab's send history (its request revisions), newest first.

        Returns:
            {tab_id, items: [{id, status, method, url, status_code,
            response_size, duration_ms, error, flow_id, sent_at, actor}],
            next_before_id, redacted}. Read a response with flow_get.
        """

        disclosure = await toolkit.disclosure()

        async with toolkit.services() as services:
            page = await services.repeater.history.page(tab_id, before_id, limit)

        record = page.model_dump(mode='json')
        record['items'] = [send_record(item, disclosure.reveal) for item in record['items']]

        return {**record, **disclosure.marker}

    @toolkit.tool('repeater_send_get', requires=(Resource.HTTP_EVIDENCE, Action.READ), read_only=True)
    async def repeater_send_get(
        tab_id:         TabId,
        send_id:        Annotated[int, Field(description='Send id (from repeater_sends_list).')],
        reveal_secrets: RevealSecrets = None,
    ) -> Dict[str, Any]:
        """
        One send of a Repeater tab with the exact request revision it sent.

        Returns:
            The send with `raw`, target and `options` (redacted by policy).
        """

        disclosure = await toolkit.disclosure(reveal_secrets)

        async with toolkit.services() as services:
            send = await services.repeater.history.get(tab_id, send_id)

        return {**send_record(send.model_dump(mode='json'), disclosure.reveal), **disclosure.marker}
