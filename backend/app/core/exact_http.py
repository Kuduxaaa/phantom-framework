"""
Sending a request byte for byte as it was written.

An HTTP client library refuses or repairs what a researcher sometimes
means to send: a Content-Length that does not match the body, two of
them, a hand-written chunked body, a lower-case method, HTTP/1.0, a
header order of their own. This sender writes the request line, the
headers and the body exactly as given over a new connection and reads
the answer. It opens the connection through the upstream proxy when one
applies and with the TLS context it is given.

A request whose version is written as `HTTP/2` goes out over HTTP/2
(`app/core/exact_h2.py`); any other version is HTTP/1.x text.

The response body is handed over with the transfer framing removed and
content codings kept. Header names keep the server's spelling.

Redirects are followed only when asked. Every request, the first
included, goes through `check`. A followed hop changes the method like a
browser does, keeps cookies on the same host only and drops
Authorization on another origin.
"""

import asyncio
import ssl

from dataclasses import dataclass, replace
from typing import Awaitable, Callable, Dict, List, Optional, Tuple
from urllib.parse import urljoin, urlsplit

from app.core.exact_errors import ConnectError, ConnectTimeout, ReadError, ReadTimeout, RemoteProtocolError, TooManyRedirects
from app.core.exact_h2 import HTTP2, Http2Exchange, request_headers
from app.core.proxy.framing import allows_body, content_length, response_framing
from app.core.upstream_proxy import current_upstream, open_tunnel
from app.core.wire_url import wire_target


Pairs = List[Tuple[bytes, bytes]]
TextPairs = List[Tuple[str, str]]

BLOCK = 65_536
MAX_LINE = 1_048_576
MAX_HEADER_LINES = 2_000
REDIRECTS = frozenset({301, 302, 303, 307, 308})
DEFAULT_PORTS = {'http': 80, 'https': 443}


class Refused(Exception):
    """
    A destination `check` does not allow.
    """


@dataclass(frozen=True)
class ExactRequest:
    """
    A request to write as it is.

    Attributes:
        method: Method as written.
        url: Absolute URL: where to connect, and what is checked.
        target: Request target as written.
        version: Protocol version as written.
        headers: Header pairs in order.
        body: Bytes after the blank line.
    """

    method:  str
    url:     str
    target:  str
    version: str
    headers: Pairs
    body:    bytes


@dataclass(frozen=True)
class Exchanger:
    """
    How to send.

    Attributes:
        context: TLS context for a host, and whether it offers HTTP/2.
        timeout: Seconds to connect, and to wait for each read.
        head: Receives the final status and headers.
        feed: Receives the final response body.
        check: Why a destination (host, url) is refused, or None.
        max_redirects: Redirects to follow; 0 follows none.
        refused: Receives the address and reason of a redirect that is not
            followed because its destination is not allowed; the answer
            that asked for it is then the final one.
    """

    context:       Callable[[str, bool], ssl.SSLContext]
    timeout:       float
    head:          Callable[[int, TextPairs], None]
    feed:          Callable[[bytes], None]
    check:         Optional[Callable[[str, str], Awaitable[Optional[str]]]] = None
    max_redirects: int = 0
    refused:       Optional[Callable[[str, str], None]] = None

    async def send(self, request: ExactRequest) -> None:
        """
        Send a request and read the final response.

        Raises:
            Refused: A destination is not allowed.
            ExactError: The exchange failed.
            ssl.SSLError: The TLS handshake failed.
        """

        reason = await self._reason(request)

        if reason is not None:
            raise Refused(reason)

        for _ in range(self.max_redirects + 1):
            following = await self._once(request, self.max_redirects > 0)

            if following is None:
                return

            request = following

        raise TooManyRedirects(f'more than {self.max_redirects} redirects')

    async def _reason(self, request: ExactRequest) -> Optional[str]:
        """
        Why a request may not be sent, or None.
        """

        return await self.check(urlsplit(request.url).hostname or '', request.url) if self.check is not None else None

    async def _once(self, request: ExactRequest, follow: bool) -> Optional[ExactRequest]:
        """
        One request and its response; the next request when the response
        is a redirect to follow.
        """

        parts = urlsplit(request.url)
        host = parts.hostname or ''
        port = parts.port or DEFAULT_PORTS[parts.scheme.lower()]

        http2 = request.version == HTTP2
        reader, writer = await self._connect(parts.scheme.lower(), host, port, http2)
        exchange = Http2Exchange(reader, writer, self.timeout) if http2 else None

        try:
            if exchange is not None:
                require_http2(writer)
                await exchange.write(request_headers(request.method, parts.scheme.lower(), parts.netloc.rpartition('@')[2], request.target, request.headers), request.body)

            else:
                await self._write(writer, request)

            status, headers = await (exchange.head() if exchange is not None else self._head(reader))
            following = redirected(request, status, headers) if follow else None

            if following is not None:
                reason = await self._reason(following)

                if reason is None:
                    return following

                if self.refused is not None:
                    self.refused(following.url, reason)

            self.head(status, headers)

            if exchange is None:
                await self._body(reader, request.method, status, headers)

            elif trailers := await exchange.body(self.feed):
                self.head(status, [*headers, *trailers])

            return None

        except (ConnectionError, asyncio.IncompleteReadError) as error:
            raise ReadError(getattr(error, 'strerror', None) or 'the server closed the connection early') from error

        finally:
            if exchange is not None:
                exchange.close()

            writer.close()

    async def _connect(self, scheme: str, host: str, port: int, http2: bool = False) -> Tuple[asyncio.StreamReader, asyncio.StreamWriter]:
        """
        A connection to the site, TLS started for https.
        """

        context = self.context(host, http2) if scheme == 'https' else None
        proxy = current_upstream()

        try:
            if proxy is not None and proxy.applies(host):
                reader, writer = await open_tunnel(proxy, host, port, self.timeout)

                if context is not None:
                    await asyncio.wait_for(writer.start_tls(context, server_hostname=host), self.timeout)

                return reader, writer

            opening = asyncio.open_connection(host, port, ssl=context, server_hostname=host if context else None, limit=MAX_LINE, happy_eyeballs_delay=0.25)

            return await asyncio.wait_for(opening, self.timeout)

        except asyncio.TimeoutError as error:
            raise ConnectTimeout(f'could not connect to {host}:{port} within {self.timeout:g} s') from error

        except ssl.SSLError:
            raise

        except (OSError, UnicodeError) as error:
            raise ConnectError(f'could not connect to {host}:{port}: {getattr(error, "strerror", None) or error}') from error

    async def _write(self, writer: asyncio.StreamWriter, request: ExactRequest) -> None:
        """
        Write the request. A server may answer and close before it has
        read everything; its answer is still read then.
        """

        line = f'{request.method} {request.target} {request.version}'.encode('utf-8')
        head = b'\r\n'.join([line, *(name + b': ' + value for name, value in request.headers)])

        writer.write(head + b'\r\n\r\n' + request.body)

        try:
            await asyncio.wait_for(writer.drain(), self.timeout)

        except asyncio.TimeoutError as error:
            raise ReadTimeout(f'the request could not be written within {self.timeout:g} s') from error

        except ConnectionError:
            return

    async def _timed(self, reading: Awaitable[bytes]) -> bytes:
        """
        A read with the time limit.
        """

        try:
            return await asyncio.wait_for(reading, self.timeout)

        except asyncio.TimeoutError as error:
            raise ReadTimeout(f'no answer within {self.timeout:g} s') from error

        except ValueError as error:
            raise RemoteProtocolError('a header line of the response is too long') from error

    async def _head(self, reader: asyncio.StreamReader) -> Tuple[int, TextPairs]:
        """
        The final response's status and headers, interim ones skipped.
        """

        while True:
            line = await self._timed(reader.readline())

            if not line:
                raise RemoteProtocolError('the server closed the connection without an answer')

            parts = line.decode('latin-1').split(None, 2)

            if len(parts) < 2 or not parts[0].upper().startswith('HTTP/') or not (parts[1].isascii() and parts[1].isdigit()):
                raise RemoteProtocolError(f'the server did not answer with HTTP: {line[:80].decode("latin-1").strip()!r}')

            status = int(parts[1])
            headers = await self._headers(reader)

            if status >= 200 or status == 101:
                return status, headers

    async def _headers(self, reader: asyncio.StreamReader) -> TextPairs:
        """
        A header block, names and order as sent.
        """

        headers: TextPairs = []

        for _ in range(MAX_HEADER_LINES):
            line = await self._timed(reader.readline())

            if line in (b'\r\n', b'\n', b''):
                return headers

            text = _text(line.rstrip(b'\r\n'))

            if text[:1] in ' \t' and headers:
                name, value = headers[-1]
                headers[-1] = (name, f'{value} {text.strip()}')

                continue

            name, _, value = text.partition(':')
            headers.append((name, value.strip(' \t')))

        raise RemoteProtocolError('the response has too many headers')

    async def _body(self, reader: asyncio.StreamReader, method: str, status: int, headers: TextPairs) -> None:
        """
        Read the body by the response's own framing.
        """

        framing = response_framing(headers, allows_body(status, method))

        if framing == 'chunked':
            await self._chunked(reader)

        elif framing == 'length':
            await self._length(reader, content_length(headers))

        elif framing == 'close':
            while block := await self._timed(reader.read(BLOCK)):
                self.feed(block)

    async def _length(self, reader: asyncio.StreamReader, expected: int) -> None:
        """
        Read a body of a declared length.
        """

        remaining = expected

        while remaining > 0:
            block = await self._timed(reader.read(min(BLOCK, remaining)))

            if not block:
                raise ReadError(f'the server closed the connection after {expected - remaining} of {expected} body bytes')

            self.feed(block)
            remaining -= len(block)

    async def _chunked(self, reader: asyncio.StreamReader) -> None:
        """
        Read a chunked body and drop its trailers.
        """

        while True:
            line = await self._timed(reader.readline())

            try:
                size = int(line.split(b';', 1)[0].strip(), 16)

            except ValueError as error:
                raise RemoteProtocolError('the response has a malformed chunk') from error

            if size <= 0:
                await self._headers(reader)

                return

            await self._length(reader, size)
            await self._timed(reader.readline())


def require_http2(writer: asyncio.StreamWriter) -> None:
    """
    Check that the server chose HTTP/2 in the TLS handshake. Without TLS
    there is nothing to choose, and its answer shows whether it speaks it.

    Raises:
        RemoteProtocolError: It did not.
    """

    tls = writer.get_extra_info('ssl_object')

    if tls is not None and tls.selected_alpn_protocol() != 'h2':
        raise RemoteProtocolError('the server does not offer HTTP/2; send the request as HTTP/1.1')


def _text(data: bytes) -> str:
    """
    Header bytes as text: UTF-8, or Latin-1 when they are not.
    """

    try:
        return data.decode('utf-8')

    except UnicodeDecodeError:
        return data.decode('latin-1')


def first(headers: TextPairs, name: str) -> Optional[str]:
    """
    The first value of a header, by its lower-case name.
    """

    return next((value for key, value in headers if key.lower() == name), None)


def _cookies(sent: Pairs, received: TextPairs) -> bytes:
    """
    The Cookie header after a response set cookies.
    """

    jar: Dict[str, str] = {}

    pieces = [piece for name, value in sent if name.lower() == b'cookie' for piece in _text(value).split(';')]
    pieces += [value.split(';', 1)[0] for name, value in received if name.lower() == 'set-cookie']

    for piece in pieces:
        name, separator, value = piece.strip().partition('=')

        if separator:
            jar[name] = value

    return '; '.join(f'{name}={value}' for name, value in jar.items()).encode('utf-8')


def redirected(request: ExactRequest, status: int, headers: TextPairs) -> Optional[ExactRequest]:
    """
    The request a redirect asks for, or None when the response is not a
    redirect that can be followed.

    Args:
        request: The request that was answered.
        status: Response status.
        headers: Response headers.
    """

    location = first(headers, 'location')

    if status not in REDIRECTS or not location:
        return None

    url = urljoin(request.url, location.strip())

    try:
        before, after = urlsplit(request.url), urlsplit(url)
        ports = (before.port or DEFAULT_PORTS.get(before.scheme), after.port or DEFAULT_PORTS.get(after.scheme))

    except ValueError as error:
        raise RemoteProtocolError(f'the redirect names an invalid address: {error}') from error

    if after.scheme not in DEFAULT_PORTS or not after.hostname:
        raise RemoteProtocolError(f'the redirect names an address that cannot be requested: {location[:80]!r}')

    method = request.method.upper()
    to_get = (status in (302, 303) and method != 'HEAD') or (status == 301 and method == 'POST')
    same_host = before.hostname == after.hostname
    same_origin = same_host and before.scheme == after.scheme and ports[0] == ports[1]

    dropped = {b'host', b'cookie'}

    if to_get:
        dropped |= {b'content-length', b'transfer-encoding', b'content-type'}

    if not same_origin:
        dropped.add(b'authorization')

    cookie = _cookies(request.headers, headers) if same_host else b''
    kept = [(name, value) for name, value in request.headers if name.lower() not in dropped]

    return replace(
        request,
        method  = 'GET' if to_get else request.method,
        url     = url.split('#', 1)[0],
        target  = wire_target(url),
        headers = [(b'Host', after.netloc.rpartition('@')[2].encode('utf-8')), *kept, *([(b'Cookie', cookie)] if cookie else [])],
        body    = b'' if to_get else request.body,
    )
