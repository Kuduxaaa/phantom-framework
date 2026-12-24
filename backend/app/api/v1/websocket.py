"""
Frames of WebSocket sessions in history (`docs/guides/proxy/websocket.md`).

Registered before the proxy router; `/frames/export.jsonl` is declared
before `/frames/{seq}` so it is not read as a sequence number.
"""

from typing import Annotated, List, Optional

from fastapi import APIRouter, Path, Query
from fastapi.responses import StreamingResponse

from app.api.deps import WsFrames
from app.core.exceptions import InvalidValueError
from app.core.websocket import opcode_number
from app.core.websocket.limits import PAGE_DEFAULT, PAGE_MAX, SEARCH_MAX
from app.repositories import FrameFilter
from app.schemas.websocket import FrameDirection, FrameOpcode, WsFramePage, WsFrameRead


router = APIRouter(tags=['proxy'])

Directions = Annotated[Optional[List[FrameDirection]], Query(max_length=2)]

Opcodes = Annotated[Optional[List[FrameOpcode]], Query(max_length=5)]

Search = Annotated[Optional[str], Query(max_length=SEARCH_MAX)]


def frame_filter(
    direction: Optional[List[str]],
    opcode:    Optional[List[str]],
    search:    Optional[str],
    after_seq: int = 0,
    limit:     int = PAGE_DEFAULT,
) -> FrameFilter:
    """
    Frame criteria from query parameters.

    Raises:
        InvalidValueError: An opcode name is unknown.
    """

    numbers = [opcode_number(name) for name in opcode or []]

    if None in numbers:
        raise InvalidValueError('Unknown opcode', details={'opcode': opcode})

    return FrameFilter(
        after_seq  = after_seq,
        limit      = limit,
        directions = direction or [],
        opcodes    = numbers,
        search     = search or None,
    )


@router.get('/flows/{flow_id}/frames', response_model=WsFramePage)
async def list_frames(
    flow_id:   int,
    frames:    WsFrames,
    after_seq: int = Query(default=0, ge=0),
    limit:     int = Query(default=PAGE_DEFAULT, ge=1, le=PAGE_MAX),
    direction: Directions = None,
    opcode:    Opcodes = None,
    search:    Search = None,
) -> WsFramePage:
    """
    Page through a WebSocket session's messages in sequence order.

    `direction` (client, server) and `opcode` (text, binary, close, ping,
    pong) repeat; `search` is a case-insensitive substring of the stored
    payload. Each payload shows its first 4 KiB (`clipped`) as text when
    it is UTF-8, else base64. Pass `next_after_seq` back as `after_seq`
    for the next page. 404 when the flow is not a WebSocket session of
    this workspace.
    """

    criteria = frame_filter(direction, opcode, search, after_seq, limit)

    return await frames.page(flow_id, criteria)


@router.get('/flows/{flow_id}/frames/export.jsonl', response_class=StreamingResponse)
async def export_frames(
    flow_id:   int,
    frames:    WsFrames,
    direction: Directions = None,
    opcode:    Opcodes = None,
    search:    Search = None,
    reveal:    Optional[bool] = None,
) -> StreamingResponse:
    """
    Download a session's messages as JSON lines, one object per message.

    The export redaction policy applies as for body downloads and HAR:
    credentials in payloads and close reasons are masked by default,
    `ask` needs `reveal=true|false` (409 without it), and a policy that
    always redacts refuses `reveal=true` (403).
    """

    criteria = frame_filter(direction, opcode, search)
    export = await frames.export(flow_id, criteria, reveal)

    async def body():
        """
        Encode the lines.
        """

        async for line in export.chunks:
            yield line.encode('utf-8')

    return StreamingResponse(
        body(),
        media_type = 'application/x-ndjson; charset=utf-8',
        headers    = {
            'Content-Disposition':    f'attachment; filename="{export.filename}"',
            'X-Content-Type-Options': 'nosniff',
            'Cache-Control':          'no-store',
            'X-Phantom-Redacted':     'true' if export.redacted else 'false',
        },
    )


@router.get('/flows/{flow_id}/frames/{seq}', response_model=WsFrameRead)
async def get_frame(
    flow_id:  int,
    frames:   WsFrames,
    seq:      int = Path(ge=1),
) -> WsFrameRead:
    """
    One message of a session with its whole stored payload.
    """

    return await frames.frame(flow_id, seq)
