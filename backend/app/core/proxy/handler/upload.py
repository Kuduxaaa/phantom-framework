"""
A request body on its way to the server while the answer may already be
coming back.

HTTP/1.1 lets a server answer before it has read the whole request, for
example to refuse an upload that is too large. The body is therefore sent
by its own task while the answer is awaited. When the answer is complete
before the body, the rest is still read from the client, for a while, and
dropped: a client that sends everything before it reads would otherwise
find its connection reset and never see the answer.
"""

import asyncio

from typing import Any, Awaitable, Callable, Iterable, Optional

from app.core.proxy.handler.wire import Tap


LINGER = 10.0
"""
Seconds the unread rest of a refused body is accepted and dropped.
"""

Send = Callable[[Any, Tap], Awaitable[object]]
"""
Sends a body: called with the destination and what receives a copy.
"""


class Upload:
    """
    One request body being sent.

    Attributes:
        forwarding: The body still goes to the server and to the capture.
    """

    def __init__(self, writer: asyncio.StreamWriter, tap: Tap):
        self._writer = writer
        self._tap = tap
        self._stopped = asyncio.Event()
        self._task: Optional[asyncio.Future] = None

    @property
    def forwarding(self) -> bool:
        return not self._stopped.is_set()

    def start(self, send: Send) -> None:
        """
        Start sending.
        """

        self._task = asyncio.ensure_future(send(self, self.tap))

    def tap(self, data: bytes) -> None:
        if self.forwarding:
            self._tap(data)

    def write(self, data: bytes) -> None:
        if self.forwarding:
            self._writer.write(data)

    def writelines(self, lines: Iterable[bytes]) -> None:
        if self.forwarding:
            self._writer.writelines(lines)

    async def drain(self) -> None:
        """
        Wait until the server takes more, or until it no longer matters.
        """

        if not self.forwarding:
            return

        room = asyncio.ensure_future(self._writer.drain())
        stopped = asyncio.ensure_future(self._stopped.wait())

        try:
            await asyncio.wait({room, stopped}, return_when=asyncio.FIRST_COMPLETED)

            if self.forwarding:
                await room

        finally:
            room.cancel()
            stopped.cancel()
            await asyncio.gather(room, stopped, return_exceptions=True)

    async def answer_line(self, reader: asyncio.StreamReader) -> bytes:
        """
        The next line the server sends.

        Raises:
            OSError, ValueError, asyncio.IncompleteReadError: The body
                could not be read from the client, or the server is gone.
        """

        line = asyncio.ensure_future(reader.readline())

        try:
            if self._task is not None:
                await asyncio.wait({line, self._task}, return_when=asyncio.FIRST_COMPLETED)

                if not line.done() and self._task.exception() is not None and not self._writer.is_closing():
                    raise self._task.exception()

            return await line

        finally:
            line.cancel()

    async def settle(self) -> bool:
        """
        End the upload once the answer was passed on.

        Returns:
            Whether the body had been sent whole, so that the connection
            can carry another request.
        """

        if self._task is None:
            return True

        if not self._task.done():
            self._stopped.set()
            await asyncio.wait({self._task}, timeout=LINGER)
            await self.cancel()

            return False

        return not self._task.cancelled() and self._task.exception() is None

    async def cancel(self) -> None:
        """
        Stop at once.
        """

        if self._task is not None:
            self._task.cancel()
            await asyncio.gather(self._task, return_exceptions=True)
