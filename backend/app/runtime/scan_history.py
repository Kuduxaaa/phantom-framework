"""
Scan requests in the HTTP history (`docs/guides/scans.md`, "Requests in
history"): when a scan's `http.record_history` is on, every request the
scan engines send (in scope, admitted, actually sent) is written to the
workspace's history as a flow with source `scan`, in batches, up to
`MAX_RECORDED` per scan. Blocked and refused requests are not written;
they stay in the scan log. On by default.
"""

import asyncio
import logging

from typing import Any, Callable, Dict, List, Optional, Tuple
from urllib.parse import urlsplit

from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.core.events import EventBus
from app.core.scope import ScopePolicy
from app.models import ProxyFlow
from app.models.proxy_flow import FlowSource
from app.runtime.flows import summary


logger = logging.getLogger(__name__)

MAX_RECORDED = 5_000

BATCH = 50

ATTEMPTS = 5

RETRY_SECONDS = 1.0


class ScanHistoryRecorder:
    """
    Writes the requests of one scan to its workspace's history.

    Attributes:
        recorded: Requests written so far.
        dropped: Requests past the limit, not written.
        lost: Requests the database refused to the end, not written.
        written: Called with each batch: (exchange, flow id) pairs.
    """

    def __init__(self, session_factory: async_sessionmaker[AsyncSession], bus: EventBus, scope: ScopePolicy, limit: int = MAX_RECORDED):
        self._session_factory = session_factory
        self._bus = bus
        self._scope = scope
        self._limit = limit
        self._pending: List[Dict[str, Any]] = []
        self.recorded = 0
        self.dropped = 0
        self.lost = 0
        self._flush_at = BATCH
        self.written: Optional[Callable[[List[Tuple[Dict[str, Any], int]]], None]] = None

    async def record(self, exchange: Dict[str, Any]) -> None:
        """
        Queue one sent exchange: method, url, request headers and body,
        and the response dictionary of the scan client.
        """

        if self.recorded + len(self._pending) >= self._limit:
            self.dropped += 1
            return

        self._pending.append(exchange)

        if len(self._pending) >= self._flush_at:
            await self.flush()

    def flow(self, exchange: Dict[str, Any]) -> ProxyFlow:
        response = exchange.get('response') or {}
        url = urlsplit(exchange['url'])
        host = (url.hostname or '').lower()
        body = exchange.get('body')
        answer = (response.get('raw') or '').encode('utf-8')

        return ProxyFlow(
            source             = FlowSource.SCAN,
            method             = (exchange.get('method') or 'GET').upper()[:16],
            scheme             = url.scheme or 'http',
            host               = host[:255],
            port               = url.port or (443 if url.scheme == 'https' else 80),
            path               = url.path or '/',
            query              = url.query or None,
            http_version       = 'HTTP/1.1',
            request_headers    = [[name, str(value)] for name, value in (exchange.get('headers') or {}).items()],
            request_body       = body.encode('utf-8') if isinstance(body, str) else body,
            request_size       = len(body or ''),
            status_code        = response.get('status_code') or None,
            response_headers   = [[name, str(value)] for name, value in (response.get('headers') or {}).items()],
            response_body      = answer or None,
            response_size      = len(answer),
            response_truncated = bool(response.get('truncated')),
            mime_type          = next((str(value).split(';')[0] for name, value in (response.get('headers') or {}).items() if name.lower() == 'content-type'), None),
            duration_ms        = int(float(response.get('elapsed') or 0) * 1000),
            in_scope           = self._scope.allows(exchange['url']),
            error              = response.get('error'),
        )

    async def flush(self) -> None:
        """
        Write the queued requests in one transaction and announce that
        the history changed. Refused requests stay queued and go out with
        the next batch.
        """

        if not self._pending:
            return

        queued, self._pending = self._pending, []

        batch = [self.flow(exchange) for exchange in queued]

        try:
            async with self._session_factory() as session:
                session.add_all(batch)
                await session.commit()

        except Exception:
            logger.warning('Could not write %s scan requests to history yet', len(batch), exc_info=True)

            self._pending  = queued + self._pending
            self._flush_at = len(self._pending) + BATCH

            return

        self._flush_at = BATCH
        self.recorded += len(batch)

        if self.written is not None:
            self.written([(exchange, flow.id) for exchange, flow in zip(queued, batch)])

        for flow in batch:
            await self._bus.emit('proxy.flow', summary(flow).model_dump(mode='json'))

    async def close(self) -> None:
        """
        Write what is still queued, patiently. What the database refuses
        to the end is counted as lost, so the scan can say so.
        """

        for attempt in range(ATTEMPTS):
            await self.flush()

            if not self._pending:
                return

            await asyncio.sleep(RETRY_SECONDS * (attempt + 1))

        self.lost += len(self._pending)
        self._pending = []
