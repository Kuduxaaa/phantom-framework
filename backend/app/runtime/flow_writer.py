"""
Capture pipeline of the embedded proxy.

Captured exchanges are queued without blocking the proxy, written to the
database in small batches and broadcast as `proxy.flow` events. A full
queue drops new flows and logs how many were lost. A batch the database
refuses is tried again before it is given up.

Before an exchange is stored, the capture filter (`app.runtime.capture`)
decides whether it is recorded; skipped exchanges are only counted. Every
exchange returns its body memory to the capture budget once it is stored,
skipped or dropped.

A WebSocket handshake arrives with its session handle: a stored
handshake gets its `ws_sessions` row in the same transaction and binds
the handle to the new flow, so its frames can be written
(`app.runtime.ws_writer`); a skipped or dropped one discards the handle,
and no frame of it is recorded.
"""

import asyncio

from typing import List, Optional, Tuple

from sqlalchemy.exc import OperationalError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.core.events import EventBus
from app.core.proxy.capture import CapturedExchange
from app.core.scope import ScopePolicy
from app.models import ProxyFlow, current_workspace
from app.runtime.capture import CaptureRuntime
from app.runtime.flows import flow_values, summary
from app.runtime.ws_handle import WsHandle
from app.runtime.ws_rows import session_row
from app.utils.logger import logger


QUEUE_LIMIT = 10_000
BATCH_SIZE = 100
BATCH_WINDOW = 0.05
ATTEMPTS = 5
RETRY_SECONDS = 1.0


class FlowWriter:
    """
    Background writer of captured flows.
    """

    def __init__(self, session_factory: async_sessionmaker[AsyncSession], bus: EventBus, capture: CaptureRuntime):
        self._session_factory = session_factory
        self._bus = bus
        self._capture = capture

        self._queue: asyncio.Queue = asyncio.Queue(maxsize=QUEUE_LIMIT)
        self._task: Optional[asyncio.Task] = None
        self._dropped = 0

    def start(self) -> None:
        """
        Start the background task if it is not running.
        """

        if self._task is None:
            self._task = asyncio.create_task(self._write_loop(), name='proxy-flow-writer')

    async def close(self) -> None:
        """
        Flush pending flows and stop the background task.
        """

        if self._task is None:
            return

        await self._queue.join()
        self._task.cancel()

        await asyncio.gather(self._task, return_exceptions=True)

        self._task = None

    def submit(self, exchange: CapturedExchange, handle: Optional[WsHandle] = None) -> None:
        """
        Enqueue a finished exchange without blocking.

        Args:
            exchange: Captured exchange.
            handle: WebSocket session of a handshake, if any.
        """

        try:
            self._queue.put_nowait((exchange, handle))

        except asyncio.QueueFull:
            exchange.release()

            if handle is not None:
                handle.discard()

            self._dropped += 1
            self._capture.dropped += 1

            if self._dropped % 1000 == 1:
                logger.warning('Proxy capture queue full; %d flows dropped so far', self._dropped)

    async def _write_loop(self) -> None:
        """
        Persist queued exchanges in batches and broadcast them.
        """

        while True:
            batch = [await self._queue.get()]
            deadline = asyncio.get_running_loop().time() + BATCH_WINDOW

            while len(batch) < BATCH_SIZE:
                timeout = deadline - asyncio.get_running_loop().time()

                if timeout <= 0:
                    break

                try:
                    batch.append(await asyncio.wait_for(self._queue.get(), timeout))

                except asyncio.TimeoutError:
                    break

            try:
                await self._persist(batch)

            except Exception:
                logger.exception('Failed to persist %d captured flows', len(batch))

            finally:
                for exchange, handle in batch:
                    exchange.release()
                    self._queue.task_done()

                    if handle is not None and handle.flow_id is None:
                        handle.discard()

    async def _persist(self, batch: List[tuple]) -> None:
        """
        Store a batch of exchanges and broadcast the new flows.

        Args:
            batch: (exchange, session handle) tuples.
        """

        async with self._session_factory() as session:
            policy = (await current_workspace(session)).scope

        kept: List[tuple] = []

        for exchange, handle in batch:
            if not self._capture.skips(exchange, policy.covers_exchange(exchange.method, exchange.url)):
                kept.append((exchange, handle))

            elif handle is not None:
                handle.discard()

        if not kept:
            return

        for attempt in range(1, ATTEMPTS + 1):
            try:
                flows, sessions = await self._store(kept, policy)
                break

            except OperationalError:
                if attempt == ATTEMPTS:
                    self._capture.dropped += len(kept)
                    raise

                logger.warning('Captured flows not stored yet; trying again', exc_info=True)
                await asyncio.sleep(RETRY_SECONDS * attempt)

        for flow, handle in sessions:
            handle.bind(flow.id)

        for flow in flows:
            await self._bus.emit('proxy.flow', summary(flow).model_dump(mode='json'))

    async def _store(self, kept: List[tuple], policy: ScopePolicy) -> Tuple[List[ProxyFlow], List[tuple]]:
        """
        Write exchanges in one transaction.

        Args:
            kept: (exchange, session handle) tuples to record.
            policy: The scope that marks each flow.

        Returns:
            The stored flows, and (flow, session handle) of the handshakes.
        """

        flows: List[ProxyFlow] = []
        sessions: List[tuple] = []

        async with self._session_factory() as session:
            for exchange, handle in kept:
                flow = ProxyFlow(**flow_values(exchange, policy, label=exchange.label or self._capture.session_label))
                session.add(flow)
                flows.append(flow)

                if handle is not None:
                    sessions.append((flow, handle))

            if sessions:
                await session.flush()
                session.add_all([session_row(flow.id, handle.capture) for flow, handle in sessions])

            await session.commit()

        return flows, sessions
