"""
WebSocket session tools: list and read the frames of a session.

Results pass through the MCP redaction policy: credentials in payloads
(JSON field by field, text and binary by format) and close reasons are
masked unless the user's policy reveals them. Redaction runs on the whole
stored payload before it is clipped.
"""

from typing import Annotated, Any, Dict, List, Optional

from pydantic import Field

from app.core.agents.permissions import Action, Resource
from app.core.websocket import opcode_number
from app.core.websocket.limits import MCP_PAGE_MAX, MCP_PAYLOAD_CHARS, MCP_PAYLOAD_CHARS_MAX, MCP_PREVIEW_CHARS, SEARCH_MAX
from app.mcp.disclosure import RevealSecrets
from app.mcp.toolkit import Toolkit
from app.mcp.tools.flow_views import clipped_body
from app.mcp.tools.params import FlowId
from app.repositories import FrameFilter
from app.schemas.websocket import FrameDirection, FrameOpcode, WsFrameRead


PayloadChars = Annotated[int, Field(
    ge          = 0,
    le          = MCP_PAYLOAD_CHARS_MAX,
    description = 'Maximum characters of each payload `content`; longer content is cut and flagged `clipped`.',
)]


def frame_result(frame: WsFrameRead, limit: int) -> Dict[str, Any]:
    """
    A frame for an agent, its payload clipped to `limit` characters.

    A list already shows only the start of each payload; that stays
    flagged `clipped` whether or not the characters are cut again.
    """

    record = frame.model_dump(mode='json')
    previewed = record['payload']['clipped']

    record['payload'] = clipped_body(record['payload'], limit)
    record['payload']['clipped'] = record['payload']['clipped'] or previewed

    return record


def register(toolkit: Toolkit) -> None:
    """
    Register the WebSocket frame tools.

    Args:
        toolkit: Tool registry bound to the runtime.
    """

    @toolkit.tool('ws_frames_list', requires=(Resource.HTTP_EVIDENCE, Action.READ), read_only=True)
    async def ws_frames_list(
        flow_id:           Annotated[int, Field(description='Flow id of a WebSocket session (flow_list with kind "websocket").')],
        after_seq:         Annotated[int, Field(ge=0, description='Cursor: only frames with a larger seq (use next_after_seq).')] = 0,
        limit:             Annotated[int, Field(ge=1, le=MCP_PAGE_MAX, description='Page size.')] = 50,
        direction:         Annotated[Optional[FrameDirection], Field(description='Only "client" or "server" messages.')] = None,
        opcodes:           Annotated[Optional[List[FrameOpcode]], Field(description='Any of text, binary, close, ping, pong.', max_length=5)] = None,
        search:            Annotated[Optional[str], Field(description='Case-insensitive substring of the stored payload.', max_length=SEARCH_MAX)] = None,
        max_payload_chars: PayloadChars = MCP_PREVIEW_CHARS,
        reveal_secrets:    RevealSecrets = None,
    ) -> Dict[str, Any]:
        """
        Page through the messages of a WebSocket session in sequence order.

        Each message has its direction (client = browser to server), opcode,
        sizes, flags (truncated by the capture limit, masked, compressed,
        inflated), close code/reason and the start of its payload: UTF-8
        text, or base64 for anything else (`payload.encoding`). Pass
        next_after_seq back as after_seq for the next page. Credentials are
        masked unless the policy reveals them (`redacted`). Use ws_frame_get
        for a whole payload.

        Returns:
            {flow_id, frames: [{seq, direction, opcode, size, wire_size,
            truncated, masked, compressed, inflated, fragments, close_code,
            close_reason, observed_at, payload: {encoding, content, kind,
            bytes, clipped, content_chars}}], next_after_seq, redacted}.
        """

        disclosure = await toolkit.disclosure(reveal_secrets)

        criteria = FrameFilter(
            after_seq  = after_seq,
            limit      = limit,
            directions = [direction] if direction else [],
            opcodes    = [opcode_number(name) for name in opcodes or []],
            search     = search,
        )

        async with toolkit.services() as services:
            page = await services.ws_frames.page(flow_id, criteria, max(max_payload_chars, 1) * 4, not disclosure.reveal)

        return {
            'flow_id':        page.flow_id,
            'frames':         [frame_result(frame, max_payload_chars) for frame in page.frames],
            'next_after_seq': page.next_after_seq,
            **disclosure.marker,
        }

    @toolkit.tool('ws_frame_get', requires=(Resource.HTTP_EVIDENCE, Action.READ), read_only=True)
    async def ws_frame_get(
        flow_id:           FlowId,
        seq:               Annotated[int, Field(ge=1, description='Sequence number of the message (from ws_frames_list).')],
        max_payload_chars: PayloadChars = MCP_PAYLOAD_CHARS,
        reveal_secrets:    RevealSecrets = None,
    ) -> Dict[str, Any]:
        """
        One message of a WebSocket session with its stored payload.

        The payload is UTF-8 text or base64 (`payload.encoding`), cut to
        max_payload_chars (`clipped`). `truncated` means the capture kept
        only the start of the message (`size` is its full length).
        Credentials are masked unless the policy reveals them.

        Returns:
            The message like ws_frames_list, plus redacted.
        """

        disclosure = await toolkit.disclosure(reveal_secrets)

        async with toolkit.services() as services:
            frame = await services.ws_frames.frame(flow_id, seq, not disclosure.reveal)

        return {**frame_result(frame, max_payload_chars), **disclosure.marker}
