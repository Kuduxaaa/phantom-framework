"""
Batched writer of attack results.

Finished results wait in memory and are written in one transaction every
`FLUSH_INTERVAL`, or sooner once `FLUSH_ROWS` are waiting: the rows are
inserted and the attack's counters raised with one UPDATE. Response
buffers go back to the capture memory budget once written.

Each write announces `attack.results {attack_id, added, sent, errors,
matched, last_index}` (counts only, never payloads), and at most every
`EVENT_INTERVAL` an `attack.updated` progress event with the live rate.
The workspace's scope is re-read with every write, so narrowing the scope
takes effect while the attack runs. When the attack row is gone
(deleted with its workspace), `gone` is set and the run stops. When a
write fails, `lost` is the first request without a stored result and the
run pauses there, so resuming sends again exactly what was not stored.
"""

import asyncio
import time

from typing import Any, Callable, Dict, List, Optional

from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.core.events import EventBus
from app.core.intruder.limits import EVENT_INTERVAL, FLUSH_INTERVAL, FLUSH_ROWS
from app.core.proxy.capture import BodyBuffer
from app.core.scope import ScopePolicy
from app.models import current_workspace
from app.repositories import AttackRepository, AttackResultRepository
from app.runtime.intruder.rate import RateMeter
from app.utils.logger import logger


class ResultWriter:
    """
    Writes the results of one attack run.

    Attributes:
        sent: Results stored so far.
        errors: Stored results with an error.
        matched: Stored results that matched.
        gone: The attack no longer exists.
        lost: Lowest request index whose result could not be stored.
    """

    def __init__(
        self,
        session_factory: async_sessionmaker[AsyncSession],
        bus:             EventBus,
        attack:          Dict[str, Any],
        meter:           RateMeter,
        on_scope:        Callable[[ScopePolicy], None],
    ):
        self._session_factory = session_factory
        self._bus = bus
        self._attack = attack
        self._meter = meter
        self._on_scope = on_scope
        self._rows: List[Dict[str, Any]] = []
        self._buffers: List[BodyBuffer] = []
        self._wake = asyncio.Event()
        self._task: Optional[asyncio.Task] = None
        self._last_event = 0.0
        self._closing = False

        self.sent = attack['sent']
        self.errors = attack['errors']
        self.matched = attack['matched']
        self.gone = False
        self.lost: Optional[int] = None

    def start(self) -> None:
        """
        Start the background loop.
        """

        self._task = asyncio.create_task(self._loop(), name=f'attack-{self._attack["id"]}-writer')

    def add(self, row: Dict[str, Any], buffer: Optional[BodyBuffer]) -> None:
        """
        Queue a finished result.
        """

        self._rows.append(row)

        if buffer is not None:
            self._buffers.append(buffer)

        if len(self._rows) >= FLUSH_ROWS:
            self._wake.set()

    async def close(self) -> None:
        """
        Stop the loop and write what is waiting. The loop is asked to
        stop rather than cancelled, so a write it is in the middle of
        completes: cancelling it there would lose the rows it had taken.
        """

        if self._task is not None:
            self._closing = True
            self._wake.set()

            await asyncio.gather(self._task, return_exceptions=True)

            self._task = None

        await self.flush()

    async def _loop(self) -> None:
        """
        Write on the interval or when many rows wait, until closed.
        """

        while not self._closing:
            try:
                await asyncio.wait_for(self._wake.wait(), timeout=FLUSH_INTERVAL)

            except asyncio.TimeoutError:
                pass

            self._wake.clear()

            if self._closing:
                return

            await self.flush()

    async def flush(self) -> None:
        """
        Write waiting rows in one transaction and announce them.
        """

        rows, buffers = self._rows, self._buffers
        self._rows, self._buffers = [], []

        if not rows or self.gone or self.lost is not None:
            self._lose(rows)
            self._release(buffers)

            return

        errors = sum(1 for row in rows if row['error'] is not None)
        matched = sum(1 for row in rows if row['is_match'])

        try:
            async with self._session_factory() as session:
                if not await AttackRepository(session).add_counts(self._attack['id'], len(rows), errors, matched):
                    self.gone = True

                    return

                await AttackResultRepository(session).insert_many(rows)
                workspace = await current_workspace(session)
                await session.commit()

        except SQLAlchemyError:
            logger.exception('Writing %d results of attack %d failed', len(rows), self._attack['id'])
            self.lost = min(row['idx'] for row in rows)

            return

        finally:
            self._release(buffers)

        self._on_scope(workspace.scope)

        self.sent += len(rows)
        self.errors += errors
        self.matched += matched
        self._meter.add(len(rows))

        await self._announce(rows)

    def _lose(self, rows: List[Dict[str, Any]]) -> None:
        """
        Remember rows that finished after a write had failed.
        """

        if self.lost is not None:
            self.lost = min([self.lost, *(row['idx'] for row in rows)])

    async def _announce(self, rows: List[Dict[str, Any]]) -> None:
        """
        Counts of a write, and throttled progress.
        """

        await self._bus.emit('attack.results', {
            'attack_id':  self._attack['id'],
            'added':      len(rows),
            'sent':       self.sent,
            'errors':     self.errors,
            'matched':    self.matched,
            'last_index': max(row['idx'] for row in rows),
        })

        now = time.monotonic()

        if now - self._last_event >= EVENT_INTERVAL:
            self._last_event = now
            await self._bus.emit('attack.updated', {'action': 'progress', 'attack': self.progress('running')})

    def progress(self, status: str) -> Dict[str, Any]:
        """
        Live counters of the attack.
        """

        return {
            'id':       self._attack['id'],
            'status':   status,
            'total':    self._attack['total'],
            'sent':     self.sent,
            'errors':   self.errors,
            'matched':  self.matched,
            'rate':     self._meter.rate(),
        }

    @staticmethod
    def _release(buffers: List[BodyBuffer]) -> None:
        """
        Return buffers to the memory budget.
        """

        for buffer in buffers:
            buffer.release()
