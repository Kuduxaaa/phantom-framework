"""
One side of an HTTP/2 connection inside a tunnel (`docs/guides/proxy/
protocols.md`, "HTTP/2").

Wraps an `h2` connection around a TLS stream: a read loop turns frames
into events and hands each stream's events to its own queue, so every
stream can be relayed by its own task; writes go out under one lock in
the order the codec produced them. Sending data waits for the peer's
flow-control window, and received data is acknowledged only once it has
been passed on, so a slow side slows the other instead of filling
memory. Server push is refused: the client side announces
`ENABLE_PUSH = 0` and the server side never pushes.
"""

import asyncio

from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple, Union

from h2.config import H2Configuration
from h2.connection import H2Connection
from h2.errors import ErrorCodes
from h2.events import (
    ConnectionTerminated,
    DataReceived,
    InformationalResponseReceived,
    RemoteSettingsChanged,
    RequestReceived,
    ResponseReceived,
    StreamEnded,
    StreamReset,
    TrailersReceived,
    WindowUpdated,
)
from h2.exceptions import FlowControlError, H2Error, ProtocolError, StreamClosedError, TooManyStreamsError
from h2.settings import SettingCodes


READ_SIZE = 65_536

STREAM_WAIT = 0.02

RawHeaders = List[Tuple[bytes, bytes]]

Item = Tuple[str, Union[RawHeaders, Tuple[bytes, int], int, None]]
"""
A stream event: ('headers' | 'info' | 'trailers', headers), ('data',
(bytes, flow-controlled length)), ('end', None) or ('reset', error code).
"""

CLOSED = 'connection closed'

NOT_HTTP2 = 'the peer did not answer with HTTP/2'


@dataclass
class Stream:
    """
    What arrived on one stream, in order.

    Attributes:
        id: Stream id.
        events: Queue of stream items.
        ended: The peer finished sending on it.
        held: Window its data took and that was not given back yet. It
            belongs to the whole connection, so a stream that is given up
            must return it or the others run dry.
    """

    id:     int
    events: asyncio.Queue = field(default_factory=asyncio.Queue)
    ended:  bool = False
    held:   int = 0


class H2Endpoint:
    """
    One side of an HTTP/2 connection.

    Attributes:
        streams: Open streams by id.
        incoming: Streams the peer opened (server side), then None once
            the connection is gone.
        closed: Set when the connection is gone.
        failure: Why the connection ended, when the peer broke the protocol
            or gave a reason.
    """

    def __init__(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter, client_side: bool, as_written: bool = False):
        self._reader = reader
        self._writer = writer
        self._client_side = client_side
        self._conn = H2Connection(H2Configuration(
            client_side                = client_side,
            header_encoding            = None,
            validate_inbound_headers   = True,
            validate_outbound_headers  = not as_written,
            normalize_outbound_headers = not as_written,
        ))
        self._lock = asyncio.Lock()
        self._window = asyncio.Event()
        self._task: Optional[asyncio.Task] = None
        self._done = False
        self._spoke = False

        self.streams: Dict[int, Stream] = {}
        self.incoming: asyncio.Queue = asyncio.Queue()
        self.closed = asyncio.Event()
        self.failure: Optional[str] = None

    async def start(self) -> None:
        """
        Send the connection preface and settings, then start reading.
        """

        self._conn.initiate_connection()

        if self._client_side:
            self._conn.update_settings({SettingCodes.ENABLE_PUSH: 0})

        await self.flush()
        self._task = asyncio.ensure_future(self._read_loop())

    async def flush(self) -> None:
        """
        Write what the codec has queued.
        """

        async with self._lock:
            data = self._conn.data_to_send()

            if data and not self._writer.is_closing():
                self._writer.write(data)
                await self._writer.drain()

    async def open_request(self, headers: RawHeaders, end: bool = False) -> Stream:
        """
        Open a stream of this (client) side with its headers.

        The id is taken and the headers queued without yielding, so
        concurrent requests go out with increasing ids as HTTP/2
        requires; while the server's concurrent-stream limit is reached
        the request waits for a stream to close.

        Raises:
            ConnectionError: The connection closed first.
        """

        while True:
            if self.closed.is_set():
                raise ConnectionError(CLOSED)

            stream = Stream(self._conn.get_next_available_stream_id())

            try:
                self._conn.send_headers(stream.id, headers, end_stream=end)

            except TooManyStreamsError:
                await asyncio.sleep(STREAM_WAIT)
                continue

            self.streams[stream.id] = stream
            await self.flush()

            return stream

    async def send_headers(self, stream_id: int, headers: RawHeaders, end: bool = False) -> None:
        self._conn.send_headers(stream_id, headers, end_stream=end)
        await self.flush()

    async def send_data(self, stream_id: int, data: bytes, end: bool = False) -> None:
        """
        Send a body, waiting for the peer's window and splitting it into
        frames of the size it accepts.

        Raises:
            ConnectionError: The stream or the connection closed first.
        """

        view = memoryview(data)

        while view:
            size = self._sendable(stream_id, len(view))

            if size == 0:
                await self._wait_window()
                continue

            self._conn.send_data(stream_id, bytes(view[:size]), end_stream=end and size == len(view))
            view = view[size:]
            await self.flush()

        if end and not data:
            self._conn.end_stream(stream_id)
            await self.flush()

    async def end_stream(self, stream_id: int) -> None:
        self._conn.end_stream(stream_id)
        await self.flush()

    async def reset(self, stream: Stream, code: int = ErrorCodes.CANCEL) -> None:
        """
        Give up a stream, also one that is already closed, and return the
        window of the data nobody will read any more.
        """

        self.streams.pop(stream.id, None)

        try:
            self._conn.reset_stream(stream.id, error_code=code)

        except ProtocolError:
            pass

        await self.acknowledge(stream, stream.held)
        await self.flush()

    async def acknowledge(self, stream: Stream, size: int) -> None:
        """
        Give the peer back window for data that was passed on.
        """

        if size <= 0:
            return

        stream.held -= size

        try:
            self._conn.acknowledge_received_data(size, stream.id)
            await self.flush()

        except ProtocolError:
            pass

    async def close(self) -> None:
        """
        Say goodbye and close the stream.
        """

        try:
            self._conn.close_connection()
            await self.flush()

        except Exception:
            pass

        if self._task is not None:
            self._task.cancel()

        try:
            self._writer.close()

        except Exception:
            pass

        self._gone()

    def drop(self) -> None:
        """
        Close at once, saying goodbye without waiting for it to be sent.
        """

        if self._task is not None:
            self._task.cancel()

        try:
            self._conn.close_connection()
            self._writer.write(self._conn.data_to_send())

        except (H2Error, OSError, RuntimeError):
            pass

        self._writer.close()
        self._gone()

    def _sendable(self, stream_id: int, wanted: int) -> int:
        if self.closed.is_set():
            raise ConnectionError(CLOSED)

        try:
            window = self._conn.local_flow_control_window(stream_id)

        except (StreamClosedError, ProtocolError, KeyError) as error:
            raise ConnectionError('the stream closed') from error

        return max(0, min(wanted, window, self._conn.max_outbound_frame_size))

    async def _wait_window(self) -> None:
        self._window.clear()
        closed = asyncio.ensure_future(self.closed.wait())
        window = asyncio.ensure_future(self._window.wait())

        try:
            await asyncio.wait({closed, window}, return_when=asyncio.FIRST_COMPLETED)

        finally:
            closed.cancel()
            window.cancel()

    async def _read_loop(self) -> None:
        try:
            while True:
                data = await self._reader.read(READ_SIZE)

                if not data:
                    break

                try:
                    events = self._conn.receive_data(data)

                except (ProtocolError, FlowControlError) as error:
                    self.failure = f'the peer broke the HTTP/2 protocol: {error}'
                    await self.flush()
                    break

                self._spoke = self._spoke or bool(events)

                for event in events:
                    self._dispatch(event)

                await self.flush()

                if self.closed.is_set():
                    break

        except (ConnectionError, OSError, asyncio.IncompleteReadError):
            pass

        except asyncio.CancelledError:
            pass

        finally:
            if not self._spoke:
                self.failure = NOT_HTTP2

            self._gone()

    def _stream(self, stream_id: int) -> Optional[Stream]:
        return self.streams.get(stream_id)

    def _dispatch(self, event: object) -> None:
        if isinstance(event, RequestReceived):
            stream = Stream(event.stream_id)
            self.streams[stream.id] = stream
            stream.events.put_nowait(('headers', list(event.headers)))
            self.incoming.put_nowait(stream)

        elif isinstance(event, (ResponseReceived, InformationalResponseReceived, TrailersReceived)):
            stream = self._stream(event.stream_id)
            kind = 'headers' if isinstance(event, ResponseReceived) else 'info' if isinstance(event, InformationalResponseReceived) else 'trailers'

            if stream is not None:
                stream.events.put_nowait((kind, list(event.headers)))

        elif isinstance(event, DataReceived):
            stream = self._stream(event.stream_id)

            if stream is not None:
                stream.held += event.flow_controlled_length
                stream.events.put_nowait(('data', (event.data, event.flow_controlled_length)))

            else:
                self._conn.acknowledge_received_data(event.flow_controlled_length, event.stream_id)

        elif isinstance(event, StreamEnded):
            stream = self._stream(event.stream_id)

            if stream is not None:
                stream.ended = True
                stream.events.put_nowait(('end', None))

        elif isinstance(event, StreamReset):
            stream = self.streams.pop(event.stream_id, None)

            if stream is not None:
                stream.events.put_nowait(('reset', int(event.error_code)))

            self._window.set()

        elif isinstance(event, (WindowUpdated, RemoteSettingsChanged)):
            self._window.set()

        elif isinstance(event, ConnectionTerminated):
            if event.error_code:
                self.failure = f'the peer closed the HTTP/2 connection: {getattr(event.error_code, "name", event.error_code)}'

            self.closed.set()

    def _gone(self) -> None:
        if self._done:
            return

        self._done = True
        self.closed.set()
        self._window.set()

        for stream in list(self.streams.values()):
            stream.events.put_nowait(('reset', int(ErrorCodes.CANCEL)))

        self.streams.clear()
        self.incoming.put_nowait(None)
