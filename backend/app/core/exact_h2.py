"""
One request over HTTP/2, for the exact sender (`app/core/exact_http.py`).

HTTP/2 has no request line: the method, the scheme, the Host header and
the target travel as `:method`, `:scheme`, `:authority` and `:path`. The
other headers go out in the order written, right or wrong, with their
names in lower case, which HTTP/2 requires. The body goes out as data
frames; nothing is added to describe its length.

Trailers of the response (gRPC puts its status there) are added after
its headers, since they are part of the answer.
"""

import asyncio

from typing import Any, Callable, List, Optional, Tuple

from h2.errors import ErrorCodes
from h2.exceptions import H2Error

from app.core.exact_errors import ReadError, ReadTimeout, RemoteProtocolError
from app.core.proxy.h2.endpoint import H2Endpoint, Item, RawHeaders, Stream
from app.core.proxy.h2.headers import split


HTTP2 = 'HTTP/2'


def request_headers(method: str, scheme: str, authority: str, target: str, headers: RawHeaders) -> RawHeaders:
    """
    A request's headers as HTTP/2 carries them.

    Args:
        method: Method as written.
        scheme: `http` or `https`.
        authority: Host of the address, used when no Host header is written.
        target: Request target as written.
        headers: Header pairs in order. The first Host becomes
            `:authority`; another one stays a header.
    """

    named: Optional[bytes] = None
    sent: RawHeaders = []

    for name, value in headers:
        key = name.strip().lower()

        if key == b'host' and named is None:
            named = value

        else:
            sent.append((key, value))

    return [
        (b':method', method.encode('utf-8')),
        (b':scheme', scheme.encode('ascii')),
        (b':authority', authority.encode('utf-8') if named is None else named),
        (b':path', target.encode('utf-8')),
        *sent,
    ]


def code_name(code: int) -> str:
    """
    The name of an HTTP/2 error code, or its number.
    """

    try:
        return ErrorCodes(code).name

    except ValueError:
        return f'error {code}'


class Http2Exchange:
    """
    One request and its response on a connection of its own.
    """

    def __init__(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter, timeout: float):
        self._endpoint = H2Endpoint(reader, writer, client_side=True, as_written=True)
        self._timeout = timeout
        self._stream: Optional[Stream] = None
        self._sending: Optional[asyncio.Task] = None

    async def write(self, headers: RawHeaders, body: bytes) -> None:
        """
        Open the stream and start sending the body. A server may answer
        before it has read everything, so the body is sent beside reading.

        Raises:
            ReadTimeout: The server took neither the headers nor the body.
            ExactError: The connection failed.
        """

        try:
            await asyncio.wait_for(self._endpoint.start(), self._timeout)
            self._stream = await asyncio.wait_for(self._endpoint.open_request(headers, end=not body), self._timeout)

        except asyncio.TimeoutError as error:
            raise ReadTimeout(f'the request could not be written within {self._timeout:g} s') from error

        except H2Error as error:
            raise RemoteProtocolError(f'the request cannot be sent over HTTP/2: {error}') from error

        except ConnectionError as error:
            raise self._ended() from error

        if body:
            self._sending = asyncio.ensure_future(self._endpoint.send_data(self._stream.id, body, end=True))
            answered = asyncio.ensure_future(self._answered())

            done, _ = await asyncio.wait({self._sending, answered}, timeout=self._timeout, return_when=asyncio.FIRST_COMPLETED)
            answered.cancel()

            if not done:
                raise ReadTimeout(f'the request could not be written within {self._timeout:g} s')

    async def head(self) -> Tuple[int, List[Tuple[str, str]]]:
        """
        The final response's status and headers, interim ones skipped.
        """

        while True:
            kind, value = await self._next()

            if kind == 'headers':
                pseudo, headers = split(value)
                status = pseudo.get(':status', '')

                if not (status.isascii() and status.isdigit()):
                    raise RemoteProtocolError('the response has no status')

                return int(status), headers

            if kind == 'end':
                raise RemoteProtocolError('the server ended the stream without an answer')

    async def body(self, feed: Callable[[bytes], None]) -> List[Tuple[str, str]]:
        """
        Read the response body to its end.

        Args:
            feed: Receives the body.

        Returns:
            Trailers of the response.
        """

        trailers: List[Tuple[str, str]] = []

        while True:
            kind, value = await self._next()

            if kind == 'data':
                data, size = value
                feed(data)
                await self._endpoint.acknowledge(self._stream.id, size)

            elif kind == 'trailers':
                trailers = split(value)[1]

            elif kind == 'end':
                return trailers

    def close(self) -> None:
        """
        Drop the connection.
        """

        if self._sending is not None:
            self._sending.cancel()
            self._sending.add_done_callback(lambda task: task.cancelled() or task.exception())

        self._endpoint.drop()

    async def _answered(self) -> None:
        """
        Return once something arrived on the stream.
        """

        while self._stream.events.empty():
            await asyncio.sleep(0.02)

    async def _next(self) -> Tuple[str, Any]:
        """
        The next item of the stream, with the time limit.
        """

        try:
            item: Item = await asyncio.wait_for(self._stream.events.get(), self._timeout)

        except asyncio.TimeoutError as error:
            raise ReadTimeout(f'no answer within {self._timeout:g} s') from error

        if item[0] == 'reset':
            raise self._ended(item[1])

        return item

    def _ended(self, code: Optional[int] = None) -> Exception:
        """
        Why the stream ended before the response did.
        """

        if self._endpoint.failure is not None:
            return RemoteProtocolError(self._endpoint.failure)

        if code is None or self._endpoint.closed.is_set():
            return ReadError('the server closed the connection early')

        return ReadError(f'the server reset the stream: {code_name(code)}')
