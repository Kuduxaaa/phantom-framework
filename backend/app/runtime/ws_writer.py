"""
Background writer of captured WebSocket frames.

Messages wait in their session's handle (`app.runtime.ws_handle`) and are
written in batches: every `FLUSH_INTERVAL`, or sooner once `FLUSH_FRAMES`
are pending, one transaction inserts the pending frames of every bound
session and refreshes their summaries. Payload memory goes back to the
capture budget once written (or dropped).

Events are throttled per session: `proxy.ws.frames {flow_id, count,
last_seq, total}` at most once per `EVENT_INTERVAL`, and one
`proxy.ws.closed` once the session ended and everything was written.

A session whose flow was deleted meanwhile (history cleared or pruned)
is discarded instead of written.
"""

import asyncio

from typing import Any, Dict, List, Optional, Set

from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.core.events import EventBus
from app.core.websocket import WsSessionCapture
from app.core.websocket.limits import EVENT_INTERVAL, FLUSH_FRAMES, FLUSH_INTERVAL, PENDING_LIMIT
from app.repositories import WsFrameRepository, WsSessionRepository
from app.runtime.capture import CaptureRuntime
from app.runtime.ws_handle import WsHandle
from app.runtime.ws_rows import frame_row
from app.utils.logger import logger


class WsWriter:
    """
    Writes the frames of every live session.
    """

    def __init__(self, session_factory: async_sessionmaker[AsyncSession], bus: EventBus, capture: CaptureRuntime):
        self._session_factory = session_factory
        self._bus = bus
        self._capture = capture

        self._handles: Set[WsHandle] = set()
        self._pending = 0
        self._wake = asyncio.Event()
        self._task: Optional[asyncio.Task] = None
        self._closing = False

    def open(self, extensions: Optional[str], protocol: Optional[str]) -> WsHandle:
        """
        Start a session under the current capture limits.

        Args:
            extensions: Negotiated extensions.
            protocol: Negotiated subprotocol.

        Returns:
            Handle whose `capture` the proxy feeds.
        """

        handle = WsHandle(self)
        handle.capture = WsSessionCapture(self._capture.ws_limits(), handle.deliver, extensions, protocol)
        handle.capture.on_close = self.wake

        self._handles.add(handle)

        return handle

    def admit(self) -> bool:
        """
        Whether one more message may wait to be written.
        """

        return self._pending < PENDING_LIMIT

    def queued(self, count: int) -> None:
        """
        Track pending messages; wake the writer when many are waiting.
        """

        self._pending += count

        if count > 0 and self._pending >= FLUSH_FRAMES:
            self.wake()

    def wake(self) -> None:
        """
        Ask for a write before the interval ends.
        """

        self._wake.set()

    def start(self) -> None:
        """
        Start the background task if it is not running.
        """

        if self._task is None:
            self._closing = False
            self._task = asyncio.create_task(self._loop(), name='proxy-ws-writer')

    async def close(self) -> None:
        """
        Write what is pending and stop. The loop is asked to stop rather
        than cancelled, so the frames of a write in progress are kept.
        """

        if self._task is not None:
            self._closing = True
            self.wake()

            await asyncio.gather(self._task, return_exceptions=True)

            self._task = None

        for handle in list(self._handles):
            if handle.capture is not None:
                handle.capture.close()

        await self.flush(final=True)

        for handle in list(self._handles):
            handle.discard()

        self._handles.clear()

    async def _loop(self) -> None:
        """
        Write on every interval or wake-up.
        """

        while not self._closing:
            try:
                await asyncio.wait_for(self._wake.wait(), FLUSH_INTERVAL)

            except asyncio.TimeoutError:
                pass

            self._wake.clear()

            if self._closing:
                return

            try:
                await self.flush()

            except asyncio.CancelledError:
                raise

            except Exception:
                logger.exception('WebSocket frame writer failed')

    async def flush(self, final: bool = False) -> None:
        """
        Write pending frames and summaries, then announce them.

        Args:
            final: Announce everything regardless of the throttle.
        """

        for handle in [item for item in self._handles if item.discarded]:
            self._handles.discard(handle)

        bound = [handle for handle in self._handles if handle.flow_id is not None]
        work = [handle for handle in bound if handle.pending or handle.summary_values() != handle.written]

        if work:
            await self._write(work)

        now = asyncio.get_running_loop().time()

        for handle in bound:
            await self._announce(handle, now, final)

    async def _write(self, work: List[WsHandle]) -> None:
        """
        One transaction: frames of every session, then their summaries.

        Args:
            work: Bound sessions with something to write.
        """

        taken = {handle: handle.take() for handle in work}
        saved = {handle: handle.checkpoint() for handle in work}
        gone: Set[WsHandle] = set()

        try:
            async with self._session_factory() as session:
                sessions = WsSessionRepository(session)
                alive = await sessions.existing([handle.flow_id for handle in work])
                gone = {handle for handle in work if handle.flow_id not in alive}
                rows: List[Dict[str, Any]] = []

                for handle in work:
                    if handle.flow_id in alive:
                        rows.extend(frame_row(handle.flow_id, message) for message in taken[handle])

                await WsFrameRepository(session).insert_many(rows)

                for handle in work:
                    if handle.flow_id not in alive:
                        continue

                    handle.account(taken[handle])
                    handle.written = handle.summary_values()

                    await sessions.set_values(handle.flow_id, handle.written)

                await session.commit()

        except Exception:
            logger.exception('Failed to write captured WebSocket frames')

            for handle in work:
                handle.rollback(saved[handle])
                handle.lost += len(taken[handle])

        finally:
            for messages in taken.values():
                WsHandle.release(messages)

        for handle in work:
            if handle in gone:
                handle.discard()

            self._capture.ws_dropped += handle.new_drops()

    async def _announce(self, handle: WsHandle, now: float, final: bool) -> None:
        """
        Emit a session's throttled events.

        Args:
            handle: Bound session.
            now: Loop time.
            final: Ignore the throttle.
        """

        if handle.discarded or handle.finished:
            return

        closing = handle.closed and not handle.pending

        if handle.unannounced and (closing or final or now - handle.announced_at >= EVENT_INTERVAL):
            kind, data = handle.frames_event()

            await self._bus.emit(kind, data)

            handle.unannounced = 0
            handle.announced_at = now

        if closing and handle.written == handle.summary_values():
            kind, data = handle.closed_event()

            await self._bus.emit(kind, data)

            handle.finished = True
            self._handles.discard(handle)

