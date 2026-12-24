"""
Traffic capture primitives.

The proxy reports every finished exchange to an optional FlowSink. The sink
must not block: the proxy hands over a CapturedExchange and keeps relaying
traffic. Bodies are copied into size-capped buffers so capturing never holds
more than the configured limit per message in memory; buffers given a
MemoryBudget (`app.core.proxy.capture_budget`) also share a global cap.
"""

import time
import weakref

from dataclasses import dataclass, field
from typing import Iterable, List, Optional, Protocol, Tuple

from app.core.proxy.capture_budget import MemoryBudget, Reservation


Headers = List[Tuple[str, str]]


class BodyBuffer:
    """
    Accumulates a message body up to a byte limit.

    With a budget, every kept byte is reserved from it; when the budget
    runs out the buffer stops keeping data for good (a body never has a
    gap), and `truncated` and `budget_truncated` are set.

    Attributes:
        limit: Maximum number of bytes kept.
        size: Total number of bytes seen, including discarded ones.
        truncated: True once data beyond the limit was discarded.
        budget_truncated: True when the shared budget cut the body.
    """

    def __init__(self, limit: int, budget: Optional[MemoryBudget] = None):
        self.limit = limit
        self.size = 0
        self.truncated = False
        self.budget_truncated = False
        self._chunks: List[bytes] = []
        self._kept = 0
        self._reservation: Optional[Reservation] = None

        if budget is not None:
            self._reservation = Reservation(budget)
            weakref.finalize(self, self._reservation.release)

    def feed(self, chunk: bytes) -> None:
        """
        Add a chunk of body data.

        Args:
            chunk: Raw bytes as relayed.
        """

        self.size += len(chunk)
        room = self.limit - self._kept

        if room <= 0:
            self.truncated = self.truncated or bool(chunk)

            return

        if len(chunk) > room:
            self.truncated = True
            chunk = chunk[:room]

        granted = len(chunk)

        if self._reservation is not None and chunk:
            granted = self._reservation.take(len(chunk))

        if granted:
            self._chunks.append(chunk[:granted])
            self._kept += granted

        if granted < len(chunk):
            self._cut_by_budget()

    def _cut_by_budget(self) -> None:
        """
        Stop keeping data for good because the shared budget is exhausted.
        """

        self.truncated = True
        self.limit = self._kept

        if not self.budget_truncated:
            self.budget_truncated = True
            self._reservation.budget.truncations += 1

    def release(self) -> None:
        """
        Return the reserved bytes to the budget; the kept bytes stay
        readable. Called once the body is stored or dropped.
        """

        if self._reservation is not None:
            self._reservation.release()

    def getvalue(self) -> bytes:
        """
        Kept body bytes.

        Returns:
            Concatenated body, at most `limit` bytes.
        """

        return b''.join(self._chunks)


@dataclass
class CapturedExchange:
    """
    One request/response exchange observed by the proxy.

    Attributes:
        method: HTTP method.
        scheme: http or https.
        host: Upstream host.
        port: Upstream port.
        path: Request path.
        query: Raw query string without '?'.
        http_version: Protocol version string.
        request_headers: Ordered request headers.
        request: Request body buffer.
        status_code: Response status, None if no response was received.
        response_headers: Ordered response headers.
        response: Response body buffer.
        error: Error description when the exchange failed.
        intercepted: A side of the exchange was held by the interceptor.
        edited: A held side was edited before it was sent.
        kind: 'http', or 'websocket' for a completed WebSocket upgrade.
        started: Monotonic start time.
        duration_ms: Total duration once finished.
        label: The account of the browser session that sent it, when the
            listener belongs to one.
    """

    method:           str
    scheme:           str
    host:             str
    port:             int
    path:             str
    query:            Optional[str]
    http_version:     Optional[str]
    request_headers:  Headers
    request:          BodyBuffer
    response:         BodyBuffer
    status_code:      Optional[int] = None
    response_headers: Headers = field(default_factory=list)
    error:            Optional[str] = None
    intercepted:      bool = False
    edited:           bool = False
    kind:             str = 'http'
    started:          float = field(default_factory=time.monotonic)
    duration_ms:      Optional[int] = None
    label:            Optional[str] = None

    def finish(self, error: Optional[str] = None) -> 'CapturedExchange':
        """
        Mark the exchange as finished.

        Args:
            error: Failure description, if the exchange failed.

        Returns:
            The same exchange.
        """

        if error:
            self.error = error

        self.duration_ms = int((time.monotonic() - self.started) * 1000)

        return self

    def release(self) -> None:
        """
        Return the memory both body buffers reserved from the budget.
        """

        self.request.release()
        self.response.release()

    @property
    def url(self) -> str:
        """
        Absolute request URL.

        Returns:
            URL including a non-default port and the query string.
        """

        default_port = 443 if self.scheme == 'https' else 80
        netloc = self.host if self.port == default_port else f'{self.host}:{self.port}'

        if ':' in self.host:
            netloc = f'[{self.host}]' if self.port == default_port else f'[{self.host}]:{self.port}'

        query = f'?{self.query}' if self.query else ''

        return f'{self.scheme}://{netloc}{self.path}{query}'

    @property
    def mime_type(self) -> Optional[str]:
        """
        Response media type without parameters.

        Returns:
            Media type such as 'text/html', or None.
        """

        for name, value in self.response_headers:
            if name.lower() == 'content-type':
                return value.split(';', 1)[0].strip().lower() or None

        return None


def header_pairs(items: Iterable[Tuple[str, str]]) -> Headers:
    """
    Copy headers into a plain list of pairs.

    Args:
        items: Header (name, value) pairs.

    Returns:
        List of (name, value) string tuples.
    """

    return [(str(name), str(value)) for name, value in items]


class FlowSink(Protocol):
    """
    Receiver of captured exchanges.
    """

    def submit(self, exchange: CapturedExchange) -> None:
        """
        Accept a finished exchange without blocking.

        Args:
            exchange: Captured exchange.
        """
