"""
One run of an attack: from a start or resume until it completes, pauses,
is cancelled or the workstation stops.

An issuer walks the strategy's lazy request sequence. For each request it
resolves the payloads, renders and checks the request, then waits for a
concurrency slot and, for a request that will be sent, a token of the
attack's bucket and of the global bucket. Each request then runs in its
own task (jitter, send, match) and hands its row to the writer.

Stopping:

- pause stops the issuer at once; requests in flight finish and are
  written, and the attack resumes at the first request not issued;
- cancel stops the issuer and abandons the requests in flight; results
  already finished are kept;
- results that cannot be stored pause the attack at the first of them;
- a stopping workstation does the same as cancel, then marks the attack
  paused at the lowest request not finished, never resuming it on its
  own.
"""

import asyncio
import random

import dataclasses

from typing import Any, Dict, List, Optional
from urllib.parse import urlsplit

from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.core.clock import utc_now
from app.core.events import EventBus
from app.core.intruder.limits import RATE_WINDOW
from app.core.proxy.capture_budget import MemoryBudget
from app.models import AttackStatus
from app.runtime.intruder.checks import Destinations
from app.runtime.intruder.outcome import record
from app.runtime.intruder.payloads import PayloadResolver, Resolved
from app.runtime.intruder.prepare import prepare
from app.runtime.intruder.rate import RateMeter, TokenBucket
from app.runtime.intruder.rows import Attempted, result_row
from app.runtime.intruder.sender import Exchange, Sender
from app.runtime.intruder.setup import RunSetup, load_setup
from app.runtime.intruder.writer import ResultWriter
from app.repositories import AttackResultRepository
from app.repositories.attack_result import BASELINE_INDEX
from app.utils.logger import logger
from app.core.exceptions import NotFoundError
from app.core.intruder.request import OutgoingRequest
from app.core.sessions.profile import ProfileValues, apply_profile
from app.services.session_profile_service import SessionProfileService


SHUTDOWN_REASON = 'Phantom stopped while the attack was running; resume it to continue'

STORAGE_REASON = 'Paused because results could not be stored; free the disk or the database, then resume'

ACTIONS = {'pause': 'paused', 'cancel': 'cancelled'}

RECORD_DELAYS = (1.0, 5.0, 15.0, 60.0, 300.0)
"""
Seconds between the attempts to record how a run ended.
"""

AUTH_STATUSES = frozenset({401, 407, 419, 440})
"""
Answers that say the session is not (or no longer) accepted. 403 is left
out: a probe is often forbidden on purpose.
"""


def signed(request: OutgoingRequest, profile: Optional[ProfileValues]) -> OutgoingRequest:
    """
    A request with the session account applied: its headers and the
    cookies of its jar that match the request, over the request's own.
    """

    if profile is None:
        return request

    path = urlsplit(request.url).path or '/'

    return dataclasses.replace(request, headers=apply_profile(request.headers, request.host, path, profile))


class AttackRun:
    """
    The execution of one attack.

    Attributes:
        attack_id: Attack primary key.
        meter: Achieved request rate.
        task: The run's main task.
        reason: Why it stops: None (still going or completed), `pause`,
            `cancel`, `shutdown`, or `auth` (too many answers in a row
            refusing the session; it pauses).
    """

    def __init__(
        self,
        session_factory: async_sessionmaker[AsyncSession],
        bus:             EventBus,
        attack_id:       int,
        agent:           bool,
        budget:          MemoryBudget,
        global_bucket:   TokenBucket,
        api_prefix:      str,
        engagement:      Optional[Any] = None,
        settings:        Optional[Any] = None,
    ):
        self._session_factory = session_factory
        self._settings = settings
        self._bus = bus
        self._engagement = engagement
        self._agent = agent
        self._budget = budget
        self._global = global_bucket
        self._api_prefix = api_prefix
        self._issuer: Optional[asyncio.Task] = None
        self._workers: Dict[int, asyncio.Task] = {}
        self._issued = 0
        self._ending = asyncio.Event()

        self.attack_id = attack_id
        self.meter = RateMeter(RATE_WINDOW)
        self.task: Optional[asyncio.Task] = None
        self.reason: Optional[str] = None
        self.auth_streak = 0
        self.auth_status: Optional[int] = None

    def start(self, after: Optional[asyncio.Task] = None) -> None:
        """
        Start the run, once a previous run of the same attack has ended.
        """

        self.task = asyncio.create_task(self._main(after), name=f'attack-{self.attack_id}')

    def stop(self, reason: str) -> None:
        """
        Stop issuing; cancel and shutdown also abandon requests in flight.
        """

        if self.reason in ('cancel', 'shutdown'):
            return

        self.reason = reason

        if reason in ('cancel', 'shutdown'):
            self._ending.set()

        if self._issuer is not None:
            self._issuer.cancel()

        if reason not in ('pause', 'auth'):
            for task in list(self._workers.values()):
                task.cancel()

    async def _main(self, after: Optional[asyncio.Task]) -> None:
        """
        Set up, issue, drain, write and record the outcome.
        """

        if after is not None:
            await asyncio.gather(after, return_exceptions=True)

        if self.reason is not None:
            return

        try:
            setup = await load_setup(self._session_factory, self._bus, self.attack_id)

            if setup is None:
                return

            await self._execute(setup)

        except Exception as error:
            logger.exception('Attack %d failed', self.attack_id)
            await self._record(AttackStatus.FAILED, [AttackStatus.RUNNING], 'failed', error=f'{error.__class__.__name__}: {error}', finished_at=utc_now())

    async def _execute(self, setup: RunSetup) -> None:
        """
        Run the attack to its end or until it is stopped.
        """

        options = setup.plan.options
        admission = None
        profile = await self._profile(options.session_profile_id)

        if self._engagement is not None:
            await self._engagement.prime(setup.rules)
            admission = self._engagement.admitter(setup.rules)

        destinations = Destinations(setup.scope, self._agent or setup.attack['actor'] == 'agent', self._api_prefix, admission)
        bucket = TokenBucket(options.rate)

        async def pace() -> None:
            """
            Wait for this attack's and the global rate.
            """

            await bucket.acquire()
            await self._global.acquire()

        writer = ResultWriter(self._session_factory, self._bus, setup.attack, self.meter, destinations.update)
        sender = Sender(options, setup.tls, setup.body_limit, self._budget, destinations.check, pace, destinations.resolved)
        slots = asyncio.Semaphore(options.concurrency)
        resolver = PayloadResolver(setup.plan, self._session_factory)

        self._issued = setup.start
        writer.start()

        if options.baseline and setup.has_base and setup.start == 0 and self.reason is None:
            await self._baseline(setup, sender, destinations, pace, profile)

        async def work(index: int, resolved: Resolved, attempted: Attempted, refusal: Optional[str]) -> None:
            """
            Send one request and queue its row.
            """

            exchange: Optional[Exchange] = None

            try:
                if refusal is None:
                    if options.jitter_ms:
                        await asyncio.sleep(random.uniform(0, options.jitter_ms / 1000))

                    exchange = await sender.send(signed(attempted.request, profile))

                row = result_row(setup.attack['id'], index, resolved, attempted, exchange, refusal, setup.plan.matchers, setup.body_limit)
                writer.add(row, exchange.body if exchange is not None else None)
                self._workers.pop(index, None)
                self._watch_auth(options.auth_failures, exchange)

                if writer.gone:
                    self.stop('cancel')

                elif writer.lost is not None and self.reason is None:
                    self.stop('storage')

            except asyncio.CancelledError:
                if exchange is not None and exchange.body is not None:
                    exchange.body.release()

                raise

            except Exception as error:
                logger.exception('Request %d of attack %d failed', index, self.attack_id)

                if exchange is not None and exchange.body is not None:
                    exchange.body.release()

                failure = f'Internal error: {error.__class__.__name__}: {error}'
                writer.add(result_row(setup.attack['id'], index, resolved, attempted, None, failure, (), setup.body_limit), None)
                self._workers.pop(index, None)

            finally:
                slots.release()

        async def issue() -> None:
            """
            Walk the request sequence.
            """

            for index, assignments in setup.plan.requests(setup.counts, setup.start):
                self._issued = index

                if self.reason is not None:
                    return

                if index in setup.done:
                    continue

                resolved = await resolver.resolve(assignments)
                attempted, refusal = prepare(setup, resolved, destinations)

                await slots.acquire()

                if refusal is None:
                    await pace()

                self._workers[index] = asyncio.create_task(work(index, resolved, attempted, refusal))
                self._issued = index + 1

        self._issuer = asyncio.create_task(issue())
        await asyncio.wait({self._issuer})

        if self._issuer.done() and not self._issuer.cancelled() and self._issuer.exception() is not None:
            self.stop('cancel')
            await asyncio.gather(*self._workers.values(), return_exceptions=True)
            await writer.close()
            await sender.close()

            raise self._issuer.exception()

        await asyncio.gather(*self._workers.values(), return_exceptions=True)
        await writer.close()
        await sender.close()
        await self._finish(setup, writer)

    async def _baseline(self, setup: RunSetup, sender: Sender, destinations: Destinations, pace: Any, profile: Optional[ProfileValues]) -> None:
        """
        Send the template with its base values and store it as the
        baseline ("Original"), pinned above the results. It is checked and
        paced like any request but counts in no result counter, and it is
        stored at a negative index so pages, exports and resume ignore it.
        """

        resolved = Resolved()
        attempted, refusal = prepare(setup, resolved, destinations)
        exchange: Optional[Exchange] = None

        try:
            if refusal is None:
                await pace()
                exchange = await sender.send(signed(attempted.request, profile))

            row = result_row(setup.attack['id'], BASELINE_INDEX, resolved, attempted, exchange, refusal, setup.plan.matchers, setup.body_limit)
            await self._store_baseline(row)

        except Exception:
            logger.exception('Baseline of attack %d failed', self.attack_id)

        finally:
            if exchange is not None and exchange.body is not None:
                exchange.body.release()

    async def _store_baseline(self, row: Dict[str, Any]) -> None:
        """
        Replace the stored baseline with a new one.
        """

        async with self._session_factory() as session:
            results = AttackResultRepository(session)

            await results.delete_baseline(self.attack_id)
            await results.insert_many([row])
            await session.commit()

    async def _finish(self, setup: RunSetup, writer: ResultWriter) -> None:
        """
        Record how the run ended.
        """

        resume_at = min([*self._workers.keys(), self._issued])

        if writer.gone:
            return

        if writer.lost is not None:
            resume_at = min(resume_at, writer.lost)
            self.reason = self.reason or 'storage'

        if self.reason is None:
            await self._record(AttackStatus.COMPLETED, [AttackStatus.RUNNING], 'completed', finished_at=utc_now(), next_index=setup.attack['total'])

        elif self.reason == 'shutdown':
            await self._record(AttackStatus.PAUSED, [AttackStatus.RUNNING], 'paused', error=SHUTDOWN_REASON, next_index=resume_at)

        elif self.reason == 'storage':
            await self._record(AttackStatus.PAUSED, [AttackStatus.RUNNING], 'paused', error=STORAGE_REASON, next_index=resume_at)

        elif self.reason == 'auth':
            message = f'Paused after {self.auth_streak} answers in a row of {self.auth_status}: the session is not accepted. Renew it, then resume.'
            await self._record(AttackStatus.PAUSED, [AttackStatus.RUNNING], 'paused', error=message, next_index=resume_at)

            if setup.plan.options.session_profile_id is not None:
                await self._expire(setup.plan.options.session_profile_id, message)

        else:
            await self._record(None, [], ACTIONS[self.reason], next_index=resume_at)

    async def _profile(self, profile_id: Optional[int]) -> Optional[ProfileValues]:
        """
        The decrypted session account the attack signs in with.

        Raises:
            RuntimeError: The chosen account no longer exists.
        """

        if profile_id is None or self._settings is None:
            return None

        try:
            async with self._session_factory() as session:
                return await SessionProfileService(session, self._bus, self._settings).values(profile_id)

        except NotFoundError as error:
            raise RuntimeError('The session account chosen for this attack no longer exists; choose another one') from error

    async def _expire(self, profile_id: Optional[int], reason: str) -> None:
        """
        Mark the attack's session account expired after the target kept
        refusing it.
        """

        try:
            async with self._session_factory() as session:
                await SessionProfileService(session, self._bus, self._settings).mark(int(profile_id), 'expired', f'An Intruder attack was refused: {reason[:200]}')

        except Exception:
            logger.warning('Could not mark session account %s expired', profile_id, exc_info=True)

    def _watch_auth(self, threshold: int, exchange: Optional[Any]) -> None:
        """
        Count answers in a row that refuse the session; pause the attack
        when they reach `threshold` instead of sending on blindly.
        """

        status = getattr(exchange, 'status_code', None)

        if threshold <= 0 or status is None:
            return

        if status in AUTH_STATUSES:
            self.auth_streak += 1
            self.auth_status = status

            if self.auth_streak >= threshold and self.reason is None:
                self.stop('auth')
        else:
            self.auth_streak = 0

    async def _record(self, status: Optional[AttackStatus], expected: List[AttackStatus], action: str, **values: Any) -> None:
        """
        Store and announce how the run ended. What stopped the results
        from being stored may stop this too, so it is tried again for a
        while; an attack left as running would look alive until the next
        start of Phantom.
        """

        for delay in (*RECORD_DELAYS, None):
            try:
                await record(self._session_factory, self._bus, self.attack_id, status, expected, action, **values)

                return

            except Exception:
                logger.exception('Recording the end of attack %d failed', self.attack_id)

            if delay is None or self._ending.is_set():
                return

            try:
                await asyncio.wait_for(self._ending.wait(), delay)

            except asyncio.TimeoutError:
                pass
