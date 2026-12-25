"""
Sending one attack request.

Requests go out through pooled httpx clients, one per upstream TLS
treatment (verified, or insecure for hosts with an exception), so
connections are reused across requests exactly like a browser would.
The clients add no headers of their own: what the template says is what
is sent, plus a missing Host. A request such a client would refuse or
repair (a Content-Length that is not the body's, a hand-written chunked
body, a lower-case method, HTTP/1.0, HTTP/2) is written exactly as rendered over
a connection of its own (`app/core/exact_http.py`).

Upstream certificates follow the saved policy (`proxy.tls`), like
replay: a verification failure is recorded with the proxy's message and
never retried. Network errors (connection, read, write, timeout,
protocol) are retried up to `retries` times, each retry paced by the
rate limit like a new request; HTTP responses, whatever their status,
are never retried. With `follow_redirects`, every hop is checked against
the scope (and the agent guard) before it is sent.

The response body is read raw (content codings kept) into a buffer
capped by the capture body limit and reserving the shared capture
memory budget; the buffer is released once the result is stored.
"""

import time

from dataclasses import dataclass, field
from typing import Awaitable, Callable, Dict, List, Optional, Tuple
from urllib.parse import urlsplit

import h11
import httpx

from app.core.exact_errors import ExactError
from app.core.exact_http import ExactRequest, Exchanger, Refused
from app.core.intruder import OutgoingRequest, RunOptions
from app.core.intruder.limits import MAX_REDIRECTS
from app.core.network_errors import network_failure
from app.core.proxy.capture import BodyBuffer
from app.core.proxy.capture_budget import MemoryBudget
from app.core.redirects import not_followed, send_following
from app.core.tls import UpstreamTLSPolicy, scheme_mismatch_message, tls_failure_message
from app.core.upstream_proxy import current_upstream
from app.core.upstream_transport import upstream_transport
from app.core.wire_url import as_typed, raw_pairs, send_as_typed, sendable, wire_target


Check = Callable[[str, str], Optional[str]]


@dataclass
class Exchange:
    """
    The outcome of sending one request.

    Attributes:
        status_code: Response status, None without a response.
        headers: Response header pairs.
        body: Response body buffer.
        duration_ms: Time of the last attempt.
        error: Failure description.
        attempts: Attempts made.
        sent: At least one attempt reached the network.
    """

    status_code: Optional[int] = None
    headers:     List[Tuple[str, str]] = field(default_factory=list)
    body:        Optional[BodyBuffer] = None
    duration_ms: int = 0
    error:       Optional[str] = None
    attempts:    int = 0
    sent:        bool = True


def wire_headers(headers: List[Tuple[str, str]]) -> List[Tuple[bytes, bytes]]:
    """
    Headers as bytes: names must be ASCII, values are sent as UTF-8.

    Raises:
        ValueError: A header name is not ASCII.
    """

    encoded = []

    for name, value in headers:
        if not name.isascii():
            raise ValueError(f'Header name {name!r} must be ASCII')

        encoded.append((name.encode('ascii'), value.encode('utf-8')))

    return encoded


def needs_exact(request: OutgoingRequest) -> bool:
    """
    Whether a pooled client would change or refuse this request.
    """

    lengths = [value for name, value in request.headers if name.strip().lower() == 'content-length']
    framed = any(name.strip().lower() == 'transfer-encoding' or name != name.strip() for name, _ in request.headers)
    honest = lengths == [str(len(request.body))] or (not lengths and not request.body)
    target = request.target if request.target is not None else '/'

    return framed or not honest or request.version != 'HTTP/1.1' or request.method != request.method.upper() or not target.startswith('/') or '#' in target


class Sender:
    """
    Sends the requests of one attack run.
    """

    def __init__(
        self,
        options:    RunOptions,
        tls:        UpstreamTLSPolicy,
        body_limit: int,
        budget:     MemoryBudget,
        check:      Check,
        pace:       Callable[[], Awaitable[None]],
        resolved:   Optional[Callable[[str], Awaitable[Optional[str]]]] = None,
    ):
        self._resolved = resolved
        self._options = options
        self._tls = tls
        self._body_limit = body_limit
        self._budget = budget
        self._check = check
        self._pace = pace
        self._clients: Dict[bool, httpx.AsyncClient] = {}

    def client(self, host: str) -> httpx.AsyncClient:
        """
        The pooled client for a host's TLS treatment.
        """

        verified = self._tls.verifies(host)

        if verified not in self._clients:
            limits = httpx.Limits(max_connections=self._options.concurrency, max_keepalive_connections=self._options.concurrency)

            verify = self._tls.context(host)
            transport = upstream_transport(current_upstream(), verify, limits)

            client = httpx.AsyncClient(
                **({'transport': transport} if transport is not None else {}),
                verify      = verify,
                timeout     = self._options.timeout,
                trust_env   = False,
                limits      = limits,
                event_hooks = {'request': [send_as_typed]},
            )

            client.headers.clear()
            self._clients[verified] = client

        return self._clients[verified]

    async def _admit(self, host: str, url: str) -> Optional[str]:
        """
        Why a request about to be sent, redirects included, is refused.
        """

        reason = self._check(host, url)

        return await self._resolved(host) if reason is None and self._resolved is not None else reason

    async def _exact(self, request: OutgoingRequest, headers: List[Tuple[bytes, bytes]], buffer: BodyBuffer) -> Tuple[int, List[Tuple[str, str]], Optional[str]]:
        """
        Write a request as rendered, over a connection of its own.

        Returns:
            Status and headers of the response, and why its redirect was
            not followed; its body is in `buffer`.
        """

        answer: List[Tuple[int, List[Tuple[str, str]]]] = []
        refused: List[str] = []

        exchanger = Exchanger(
            context       = self._tls.context,
            timeout       = self._options.timeout,
            head          = lambda status, received: answer.append((status, received)),
            feed          = buffer.feed,
            check         = self._admit,
            max_redirects = MAX_REDIRECTS if self._options.follow_redirects else 0,
            refused       = lambda url, reason: refused.append(not_followed(url, reason)),
        )

        if request.host_header is None and request.version != 'HTTP/1.0':
            headers = [(b'Host', urlsplit(request.url).netloc.encode('utf-8')), *headers]

        await exchanger.send(ExactRequest(
            method  = request.method,
            url     = request.url,
            target  = sendable(request.target) if request.target is not None else wire_target(request.url),
            version = request.version,
            headers = headers,
            body    = request.body,
        ))

        return (*answer[-1], refused[0] if refused else None)

    async def close(self) -> None:
        """
        Close every pooled client.
        """

        for client in self._clients.values():
            await client.aclose()

        self._clients.clear()

    async def send(self, request: OutgoingRequest) -> Exchange:
        """
        Send a request, retrying network errors.

        Args:
            request: The request.

        Returns:
            Exchange; failures are reported in `error`, never raised.
        """

        try:
            headers = wire_headers(request.headers)

        except ValueError as error:
            return Exchange(error=str(error), sent=False)

        attempts = 0

        while True:
            attempts += 1
            buffer = BodyBuffer(self._body_limit, self._budget)
            started = time.monotonic()

            try:
                if needs_exact(request):
                    status, received, refused = await self._exact(request, headers, buffer)

                    return Exchange(status, received, buffer, elapsed(started), refused, attempts)

                client = self.client(request.host)
                first = client.build_request(request.method, request.url, headers=headers, content=request.body or None, extensions=as_typed(request.url))
                response, refused = await send_following(client, first, MAX_REDIRECTS if self._options.follow_redirects else 0, self._admit)

                try:
                    status = response.status_code
                    received = raw_pairs(response.headers)

                    async for chunk in response.aiter_raw():
                        buffer.feed(chunk)

                finally:
                    await response.aclose()

                return Exchange(status, received, buffer, elapsed(started), refused, attempts)

            except Refused as error:
                buffer.release()

                return Exchange(error=str(error), attempts=attempts, duration_ms=elapsed(started))

            except (httpx.TransportError, ExactError, OSError) as error:
                buffer.release()
                failure = tls_failure_message(error, request.host) or scheme_mismatch_message(error, request.host)

                if failure is not None or attempts > self._options.retries:
                    return Exchange(error=failure or network_failure(error, self._options.timeout), attempts=attempts, duration_ms=elapsed(started))

            except (httpx.HTTPError, httpx.InvalidURL, h11.ProtocolError) as error:
                buffer.release()

                return Exchange(error=network_failure(error, self._options.timeout), attempts=attempts, duration_ms=elapsed(started))

            await self._pace()


def elapsed(started: float) -> int:
    """
    Milliseconds since a monotonic stamp.
    """

    return int((time.monotonic() - started) * 1000)
