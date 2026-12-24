"""
Reading and exporting the frames of a WebSocket session.
"""

import json

from dataclasses import dataclass, replace
from typing import AsyncIterator, Optional

from sqlalchemy.ext.asyncio import AsyncSession

from app.core.events import EventBus
from app.core.exceptions import ConflictError, NotFoundError
from app.core.redaction import export_decision
from app.core.redaction.policy import EXPORT_SETTING
from app.core.websocket.limits import EXPORT_PAGE, PREVIEW_BYTES
from app.models import FlowKind, ProxyFlow
from app.repositories import FrameFilter, WsFrameRepository
from app.schemas.websocket import WsFrameRead, WsFramePage
from app.services.base import BaseService
from app.services.proxy_service import ProxyService
from app.services.setting_service import SettingService
from app.services.websocket.frame_views import export_line, frame_read


@dataclass(frozen=True)
class FrameExport:
    """
    A prepared, streamable JSON lines export.

    Attributes:
        filename: Suggested file name.
        redacted: Credentials are masked.
        chunks: One line per frame.
    """

    filename: str
    redacted: bool
    chunks:   AsyncIterator[str]


class WsFrameService(BaseService):
    """
    Frame lists, single frames and exports of one session.
    """

    def __init__(self, session: AsyncSession, bus: EventBus):
        super().__init__(session, bus)

        self.proxy = ProxyService(session, bus)
        self.settings = SettingService(session, bus)
        self.frames = WsFrameRepository(session)

    async def session_flow(self, flow_id: int) -> ProxyFlow:
        """
        The handshake flow of a session in a workspace.

        Args:
            flow_id: Flow primary key.

        Returns:
            The flow.

        Raises:
            NotFoundError: The flow is not in this workspace or is not a
                WebSocket session.
        """

        flow = await self.proxy.owned(flow_id)

        if flow.kind != FlowKind.WEBSOCKET.value:
            raise NotFoundError('WebSocket session of flow', flow_id)

        return flow

    async def page(
        self,
        flow_id:  int,
        criteria: FrameFilter,
        preview:  int = PREVIEW_BYTES,
        redact:   bool = False,
    ) -> WsFramePage:
        """
        One page of frames in sequence order.

        Args:
            flow_id: Session flow.
            criteria: Filters and cursor.
            preview: Payload bytes shown per frame.
            redact: Mask credentials (MCP policy).

        Returns:
            WsFramePage with the next cursor.

        Raises:
            NotFoundError: The session is not in this workspace.
        """

        await self.session_flow(flow_id)

        frames = await self.frames.page(flow_id, criteria)
        more = len(frames) == criteria.limit

        return WsFramePage(
            flow_id        = flow_id,
            frames         = [frame_read(frame, preview, redact) for frame in frames],
            next_after_seq = frames[-1].seq if more else None,
        )

    async def frame(self, flow_id: int, seq: int, redact: bool = False) -> WsFrameRead:
        """
        One frame with its whole stored payload.

        Args:
            flow_id: Session flow.
            seq: Sequence number.
            redact: Mask credentials (MCP policy).

        Returns:
            WsFrameRead.

        Raises:
            NotFoundError: The session or the frame does not exist.
        """

        await self.session_flow(flow_id)

        frame = await self.frames.by_seq(flow_id, seq)

        if frame is None:
            raise NotFoundError(f'Frame of flow {flow_id}', seq)

        return frame_read(frame, redact=redact)

    async def export(self, flow_id: int, criteria: FrameFilter, reveal: Optional[bool]) -> FrameExport:
        """
        Prepare a JSON lines export of a session's frames. Every check
        happens here, before the first byte is sent.

        Args:
            flow_id: Session flow.
            criteria: Frame filters (the cursor and page size are ignored).
            reveal: The user's choice for this export, if any.

        Returns:
            FrameExport streaming one JSON object per line.

        Raises:
            NotFoundError: The session is not in this workspace.
            ConflictError: The policy asks and no choice was given.
            PermissionDeniedError: An unredacted export was requested
                while the policy always redacts.
        """

        await self.session_flow(flow_id)

        decision = export_decision((await self.settings.redaction()).export.mode, reveal)

        if decision == 'ask':
            raise ConflictError(
                'Choose whether this export includes secrets',
                details = {'policy': EXPORT_SETTING, 'confirm': 'reveal=true or reveal=false'},
            )

        redact = decision == 'redact'
        cursor = replace(criteria, after_seq=0, limit=EXPORT_PAGE)

        async def chunks() -> AsyncIterator[str]:
            """
            The export, one frame per line, read a page at a time.
            """

            page = replace(cursor)

            while True:
                frames = await self.frames.page(flow_id, page)

                for frame in frames:
                    yield json.dumps(export_line(frame, redact), ensure_ascii=False, separators=(',', ':')) + '\n'

                if len(frames) < page.limit:
                    return

                page = replace(page, after_seq=frames[-1].seq)

        return FrameExport(f'phantom-flow-{flow_id}-frames.jsonl', redact, chunks())
