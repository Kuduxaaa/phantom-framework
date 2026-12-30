"""
Scan runner.

Executes queued scans in the API process with a bounded number of workers.
The runner is the only component that moves a scan through its lifecycle
(queued -> running <-> paused -> completed | failed | cancelled), so the
stored status always matches what is actually happening. A paused scan
keeps its worker and waits before its next request (the HTTP client's
gate) until it is resumed or cancelled. Activity is streamed over the
event bus as it happens:

- `scan.updated`  full scan representation after every status change
- `scan.log`      one activity log line
- `scan.progress` stage progress (throttled)
- `scan.traffic`  requests sent and pages found (batched, `scan_traffic.py`)

The runner sits behind a small interface (submit / cancel / pause / resume /
snapshot) so a
queue-backed remote executor can replace it without touching the API.
"""

import asyncio
import time

from collections import deque
from dataclasses import dataclass, field
from datetime import datetime, timezone
from functools import partial
from typing import Any, Callable, Deque, Dict, List, Optional, Set, Tuple
from urllib.parse import urlsplit

from sqlalchemy import select, update
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.services.scan_notices import notice_scan, notice_session_lost
from app.runtime.live_scope import LiveScope, ended, follow
from app.runtime.research import Site
from app.runtime.scan_history import ScanHistoryRecorder
from app.runtime.scan_traffic import STORED_REQUESTS, ScanTraffic
from app.core.engagement import Refusal, rules_from
from app.core.events import EventBus
from app.core.signatures.compiler import compile_signature
from app.core.signatures.payload_refs import MAX_VALUES as MAX_REF_VALUES, collection_refs, resolve
from app.engines import FindingReport, ScanContext
from app.engines.session_watch import MAX_TRIES, SessionWatch
from app.core.exceptions import NotFoundError
from app.core.pacing import pace_of
from app.core.redaction.patterns import is_sensitive_header
from app.core.scope import extract_host
from app.core.sessions.profile import ProfileValues
from app.engines.http import ScanStopped, ScopedHTTPClient, SessionRejected, TestingRefused
from app.engines.registry import EngineRegistry
from app.models import Finding, Scan, ScanStatus, Signature, SignatureSource, Target, TargetStatus, current_workspace
from app.models.scan import ACTIVE_STATUSES
from app.models.session_profile import SessionProfile
from app.repositories import PayloadCollectionRepository, PayloadItemRepository, ReconRunRepository, ScanRepository, SignatureRepository
from app.repositories.proxy_flow import ProxyFlowRepository
from app.repositories.reach import scan_policy
from app.schemas.scan import ScanRead
from app.services.finding_service import FindingService
from app.services.session_login import SessionLoginService
from app.services.session_profile_service import SessionProfileService
from app.services.signature_service import is_community
from app.services.target_service import TargetService
from app.services.upstream_tls_service import UpstreamTLSService
from app.utils.logger import logger


LOG_LIMIT = 2000
STORED_LOG_LIMIT = 500

STORED_ENDERS = 50

SESSION_WAIT = 12 * 3600
"""
Seconds a scan that lost its session waits for a new one.
"""

MAX_OBSERVED = 2_000
PROGRESS_INTERVAL = 0.25
ABANDON_ATTEMPTS = 5
ABANDON_PAUSE = 0.2

API_ADDRESSES = 10


@dataclass
class RunState:
    """
    In-memory state of a scan that is executing.

    Attributes:
        scan_id: Scan primary key.
        log: Recent activity lines.
        progress: Latest progress per stage.
        findings: Number of findings recorded.
        task: Asyncio task executing the scan.
        cancel_requested: True when a user asked to cancel.
        last_progress_emit: Monotonic time of the last progress event.
        matched_signatures: Signature primary keys that produced a finding.
        observed: Every finding the scan reported (new or already known)
            with the id it is recorded under, for listing and comparing.
        scan: The scan row the worker holds, once it runs.
        go: Set while the scan may send requests; cleared while paused.
        traffic: What it sends, once it runs.
        session_lost: Why the scan waits for a new session, while it does.
        take_session: Gives the running scan other session headers.
    """

    scan_id:            int
    log:                Deque[Dict[str, Any]] = field(default_factory=lambda: deque(maxlen=LOG_LIMIT))
    progress:           Dict[str, Dict[str, int]] = field(default_factory=dict)
    findings:           int = 0
    confirmed_ids:      Set[int] = field(default_factory=set)
    record_lock:        asyncio.Lock = field(default_factory=asyncio.Lock)
    task:               Optional[asyncio.Task] = None
    cancel_requested:   bool = False
    last_progress_emit: float = 0.0
    matched_signatures: Set[int] = field(default_factory=set)
    observed:           List[Dict[str, Any]] = field(default_factory=list)
    scan:               Optional[Scan] = None
    go:                 asyncio.Event = field(default_factory=lambda: _open_event())
    traffic:            Optional[ScanTraffic] = None
    signature_preparation: Dict[str, int] = field(default_factory=dict)
    session_lost:       Optional[str] = None
    take_session:       Optional[Callable[[Dict[str, str]], None]] = None

    @property
    def paused(self) -> bool:
        """
        Whether the scan waits for a resume.
        """

        return not self.go.is_set()


def _open_event() -> asyncio.Event:
    """
    An event that starts set.
    """

    event = asyncio.Event()
    event.set()

    return event


class ScanRunner:
    """
    In-process executor for scans.
    """

    def __init__(
        self,
        session_factory: async_sessionmaker[AsyncSession],
        bus:             EventBus,
        registry:        EngineRegistry,
        concurrency:     int = 2,
    ):
        self._session_factory = session_factory
        self._bus = bus
        self._registry = registry
        self._concurrency = concurrency

        self._queue = asyncio.Queue()
        self._workers: List[asyncio.Task] = []
        self._states: Dict[int, RunState] = {}
        self._cancelled_queued: Set[int] = set()
        self.session_wait: float = SESSION_WAIT
        self.halted: Callable[[], bool] = lambda: False
        self.safety: Optional[Any] = None
        self.engagement: Optional[Any] = None
        self.settings: Optional[Any] = None
        self.oob: Optional[Any] = None
        self.pages: Optional[Any] = None
        self.research: Optional[Any] = None

    async def start(self) -> None:
        """
        Recover scans interrupted by a restart and start the workers.
        """

        await self._recover()

        self._workers = [
            asyncio.create_task(self._worker(index), name=f'scan-worker-{index}')
            for index in range(self._concurrency)
        ]

    async def stop(self) -> None:
        """
        Stop the workers; running scans are marked as interrupted.
        """

        running = [state.task for state in self._states.values() if state.task and not state.task.done()]

        for task in running + self._workers:
            task.cancel()

        await asyncio.gather(*running, *self._workers, return_exceptions=True)

        self._workers.clear()

    def health(self) -> Dict[str, Any]:
        """
        Workers alive and configured, scans queued and running, for
        diagnostics.
        """

        return {
            'workers':    self._concurrency,
            'alive':      sum(1 for task in self._workers if not task.done()),
            'queued':     self._queue.qsize(),
            'running':    sum(1 for state in self._states.values() if state.task and not state.task.done()),
        }

    async def submit(self, scan_id: int) -> None:
        """
        Queue a scan for execution.

        Args:
            scan_id: Primary key of a scan in the queued status.
        """

        await self._queue.put(scan_id)

    async def cancel(self, scan_id: int) -> bool:
        """
        Cancel a queued or running scan. A scan marked running that no
        worker holds any more is ended as well, so it can be deleted.

        Args:
            scan_id: Scan primary key.

        Returns:
            True if the scan was active and is now being cancelled.
        """

        state = self._states.get(scan_id)

        if state is not None and state.task is None:
            state.cancel_requested = True

            return True

        if state is not None and state.task is not None and not state.task.done():
            if not state.cancel_requested:
                state.cancel_requested = True
                state.task.cancel()

            return True

        async with self._session_factory() as session:
            scan = await ScanRepository(session).get_with_target(scan_id)

            if scan is None or scan.status not in ACTIVE_STATUSES:
                return False

            queued = scan.status == ScanStatus.QUEUED

            if queued:
                self._cancelled_queued.add(scan_id)
                scan.cancel()

                await session.commit()
                await self._announce_scan(scan)

        if not queued and scan_id not in self._states:
            await self._abandon(scan_id, RunState(scan_id=scan_id, cancel_requested=True))

        return True

    async def pause(self, scan_id: int) -> bool:
        """
        Pause a running scan before its next request.

        A request already on the wire finishes first; engines that work
        without sending requests (matching a response already received)
        may still record findings until they ask for the next one.

        Args:
            scan_id: Scan primary key.

        Returns:
            True when the scan is now paused (or already was).
        """

        state = self._states.get(scan_id)

        if state is None or state.scan is None or state.task is None or state.task.done() or state.cancel_requested:
            return False

        if state.paused:
            return True

        state.scan.pause()
        state.go.clear()

        await self._store_status(state.scan)
        await self._log(state, 'warn', 'Scan paused')

        for stage, seen in list(state.progress.items()):
            await self._progress(state, stage, seen['done'], seen['total'], force=True)

        await self._announce_scan(state.scan)

        return True

    async def resume(self, scan_id: int) -> bool:
        """
        Let a paused scan send requests again.

        Args:
            scan_id: Scan primary key.

        Returns:
            True when the scan is running again (or already was).
        """

        state = self._states.get(scan_id)

        if state is None or state.scan is None or state.task is None or state.task.done() or state.cancel_requested:
            return False

        if not state.paused:
            return True

        self._go_on(state)

        await self._store_status(state.scan)
        await self._log(state, 'info', 'Scan resumed')
        await self._announce_scan(state.scan)

        return True

    @staticmethod
    def _go_on(state: RunState) -> None:
        """
        Open the gate of a paused scan, whatever it waited for.
        """

        state.session_lost = None
        state.scan.result_summary = {key: value for key, value in (state.scan.result_summary or {}).items() if key != 'session_lost'}
        state.scan.resume()
        state.go.set()

    async def change_session(self, scan_id: int, headers: Dict[str, str]) -> bool:
        """
        Give a running scan other session headers: its next request
        carries them. A scan that waits for a session goes on; one the
        user paused stays paused.

        Args:
            scan_id: Scan primary key.
            headers: `Cookie`, `Authorization` or others, by name.

        Returns:
            True when the scan took them.
        """

        state = self._states.get(scan_id)

        if state is None or state.take_session is None or state.task is None or state.task.done() or state.cancel_requested:
            return False

        state.take_session(headers)
        await self._log(state, 'info', f'New session from you ({", ".join(headers)})')

        if state.session_lost is not None and state.paused:
            return await self.resume(scan_id)

        await self._store_status(state.scan)
        await self._announce_scan(state.scan)

        return True

    async def _ask_session(self, state: RunState, reason: str) -> bool:
        """
        Pause a scan whose session has ended and wait until the user gives
        it another one or resumes it.

        Returns:
            False when nobody did in `session_wait` seconds.
        """

        if state.scan is None or state.cancel_requested:
            return False

        if state.session_lost is None:
            state.session_lost = reason
            state.scan.result_summary = {**(state.scan.result_summary or {}), 'session_lost': reason}
            await self._log(state, 'warn', f'{reason}. Waiting for a new session')
            await self.pause(state.scan_id)
            await self._store_status(state.scan)
            await self._announce_scan(state.scan)

            async with self._session_factory() as session:
                await notice_session_lost(session, self._bus, state.scan_id, reason)

        try:
            await asyncio.wait_for(state.go.wait(), self.session_wait)

        except TimeoutError:
            if state.paused:
                self._go_on(state)

            return False

        return True

    async def _store_status(self, scan: Scan) -> None:
        """
        Write a scan's status, setup and what it waits for at once, from a session of its own, so the
        change is visible while the worker's session stays open.
        """

        async with self._session_factory() as session:
            await session.execute(update(Scan).where(Scan.id == scan.id).values(status=scan.status, config=scan.config, result_summary=scan.result_summary))
            await session.commit()

    async def cancel_all(self) -> int:
        """
        Cancel every queued and running scan (the emergency stop).

        Returns:
            How many scans were cancelled.
        """

        async with self._session_factory() as session:
            ids = [scan.id for scan in await ScanRepository(session).list_active()]

        cancelled = 0

        for scan_id in ids:
            if await self.cancel(scan_id):
                cancelled += 1

        return cancelled

    def snapshot(self, scan_id: int) -> Optional[Dict[str, Any]]:
        """
        Live log and progress of an executing scan.

        Args:
            scan_id: Scan primary key.

        Returns:
            Dictionary with `log`, `progress` and `traffic`, or None if not
            executing.
        """

        state = self._states.get(scan_id)

        if state is None:
            return None

        return {'log': list(state.log), 'progress': dict(state.progress), 'traffic': state.traffic.snapshot() if state.traffic is not None else None}

    async def _recover(self) -> None:
        """
        Fail scans left running by a previous process and requeue queued
        ones; scans queued for an execution environment wait for its worker.
        """

        async with self._session_factory() as session:
            scans = await ScanRepository(session).list_active()

            for scan in scans:
                if scan.status == ScanStatus.QUEUED and scan.environment_id is not None:
                    continue

                if scan.status == ScanStatus.QUEUED:
                    await self._queue.put(scan.id)

                else:
                    scan.fail('Interrupted: Phantom restarted while the scan was running')

            await session.commit()

    async def _worker(self, index: int) -> None:
        """
        Pull scans from the queue and execute them one at a time.

        Args:
            index: Worker number (for task naming only).
        """

        while True:
            scan_id = await self._queue.get()

            try:
                if scan_id in self._cancelled_queued:
                    self._cancelled_queued.discard(scan_id)
                    continue

                if self.halted():
                    await self.cancel(scan_id)
                    self._cancelled_queued.discard(scan_id)
                    continue

                task = asyncio.create_task(self._execute(scan_id), name=f'scan-{scan_id}')

                await asyncio.wait({task})

            except asyncio.CancelledError:
                raise

            except Exception:
                logger.exception('Scan worker %s failed while handling scan %s', index, scan_id)

            finally:
                self._queue.task_done()

    async def _execute(self, scan_id: int) -> None:
        """
        Run one scan through its engine pipeline.

        The scan is claimed with an atomic queued -> running update, so a scan
        cancelled while it waited in the queue can never start. Run state is
        registered before the first await, so a cancel request always reaches
        this task. Once a user cancel has been delivered, further cancels are
        ignored (see `cancel`), which keeps the final persistence intact.

        Args:
            scan_id: Scan primary key.
        """

        state = RunState(scan_id=scan_id, task=asyncio.current_task())
        self._states[scan_id] = state

        try:
            async with self._session_factory() as session:
                claimed = await session.execute(
                    update(Scan)
                    .where(Scan.id == scan_id, Scan.status == ScanStatus.QUEUED)
                    .values(status=ScanStatus.RUNNING, started_at=datetime.now(timezone.utc))
                )

                await session.commit()

                if claimed.rowcount == 0:
                    return

                scan = await ScanRepository(session).get_with_target(scan_id)
                await self._run_claimed(session, scan, state)

        except asyncio.CancelledError:
            await self._abandon(scan_id, state)

            if not state.cancel_requested:
                raise

        except Exception as error:
            logger.exception('Scan %s ended without saving its result', scan_id)
            await self._abandon(scan_id, state, f'Phantom could not save the result: {error.__class__.__name__}')

        finally:
            self._states.pop(scan_id, None)

    async def _run_claimed(self, session: AsyncSession, scan: Scan, state: RunState) -> None:
        """
        Execute a scan that this worker has claimed (status running).

        Args:
            session: Database session holding the scan.
            scan: Scan with its target loaded.
            state: Run state of the scan.
        """

        target = scan.target
        workspace = await current_workspace(session)
        config = scan.config or {}
        http_options = config.get('http', {})
        state.scan = scan

        await self._announce_scan(scan)

        admission = None

        if self.engagement is not None:
            rules = rules_from(workspace.engagement)
            await self.engagement.prime(rules)
            admission = self.engagement.admitter(rules)

        profile_id = http_options.get('session_profile_id')
        profile, missing = await self._profile(session, profile_id)

        site = extract_host(config['url'])
        scope = LiveScope(workspace.scope)
        bounds = LiveScope(scan_policy(workspace.scope, site))

        async def reread() -> None:
            async with self._session_factory() as fresh:
                scope.policy = (await current_workspace(fresh)).scope

            bounds.policy = scan_policy(scope.policy, site)

        history = ScanHistoryRecorder(self._session_factory, self._bus, scope) if http_options.get('record_history') else None

        traffic = state.traffic = ScanTraffic(self._bus, scan.id)
        closed: Set[str] = set()
        answered: Set[str] = set()

        async def sent(exchange: Dict[str, Any], *, session_control: bool = False) -> None:
            exchange['row'] = traffic.exchange(exchange, observe_auth=not session_control)
            status = exchange['response'].get('status_code') or 0
            path = urlsplit(exchange['url']).path or '/'

            if status == 401:
                closed.add(path)

            elif 200 <= status < 300:
                answered.add(path)

            if history is not None:
                await history.record(exchange)

        if history is not None:
            history.written = lambda pairs: traffic.linked((exchange['row'], flow_id) for exchange, flow_id in pairs)

        pace = pace_of(http_options.get('requests_per_second'))

        async def turn() -> None:
            if pace is not None:
                await pace()

            await state.go.wait()

        limits = dict(
            start            = config['url'],
            admission        = admission,
            recorder         = sent,
            gate             = state.go.wait,
            pace             = pace,
            timeout          = int(http_options.get('timeout', 15)),
            follow_redirects = bool(http_options.get('follow_redirects', False)),
            tls              = await UpstreamTLSService(session, self._bus).policy(),
        )
        headers = dict(http_options.get('headers', {}))
        http = ScopedHTTPClient(bounds, profile=profile, headers=headers, **limits)
        stranger: Optional[ScopedHTTPClient] = None
        watch: Optional[SessionWatch] = None

        if http.with_session:
            http.avoid.update(await ScanRepository(session).session_enders(target.id))
            control_limits = {**limits, 'recorder': partial(sent, session_control=True)}
            public_headers = {name: value for name, value in headers.items() if not is_sensitive_header(name)}
            stranger = ScopedHTTPClient(bounds, headers=public_headers, **control_limits)
            watch = SessionWatch(http, stranger, partial(self._log, state), await self._renewal(session, profile_id))

        account = profile_id if profile is not None else None
        given = dict(headers)
        work: Optional[Site] = None

        async def ask(reason: str) -> bool:
            if account is not None:
                await self._expire_profile(account, reason)

            if not await self._ask_session(state, reason):
                return False

            if account is not None:
                async with self._session_factory() as fresh:
                    http.profile = (await self._profile(fresh, account))[0] or http.profile

            return True

        def take(session_headers: Dict[str, str]) -> None:
            nonlocal account

            account = None
            merged = http.use_session(session_headers)
            given.clear()
            given.update(merged)

            if work is not None:
                work.profile_id = None

            if watch is not None:
                watch.replaced()

            scan.config = {**(scan.config or {}), 'http': {**http_options, 'headers': merged, 'session_profile_id': None}}

        if watch is not None:
            watch.ask = ask

        http.refused = watch.refused if watch is not None else ask
        state.take_session = take

        context = ScanContext(
            scan_id     = scan.id,
            base_url    = config['url'],
            config      = config,
            http        = http,
            on_log      = lambda level, text: self._log(state, level, text),
            on_progress = lambda stage, done, total: self._progress(state, stage, done, total),
            on_finding  = lambda finding: self._record_finding(state, target.id, finding),
        )

        summary: Dict[str, Any] = {}
        interrupted = False
        completed = False
        following = asyncio.create_task(follow(self._bus, reread))

        try:
            if missing:
                summary['session_rejected'] = True
                raise RuntimeError('The session account chosen for this scan no longer exists; choose another one and re-run the scan')

            if profile is not None:
                await self._log(state, 'info', 'Signing in with the chosen session account')

            if self.pages is not None and await asyncio.to_thread(self.pages.available):
                context.inputs['browse'] = lambda start, limit: self.pages.crawl(
                    start, bounds, limit, record=history is not None, headers=dict(given), profile=http.profile, admission=admission, gate=turn, watch=watch, client=http,
                )

            if 'crawler' in config.get('engines', []):
                context.inputs['known'] = await ProxyFlowRepository(session).pages_of(config['url'], int(config.get('crawl', {}).get('max_pages', 100)) // 2)

                if config.get('crawl', {}).get('historical', True):
                    context.inputs['archived'] = await ReconRunRepository(session).archive_urls_of(site, int(config.get('crawl', {}).get('max_pages', 100)) // 2)

            if 'signature' in config.get('engines', []):
                context.inputs['json_points'] = await ProxyFlowRepository(session).json_requests_of(config['url'], 25)
                context.inputs['api_paths'] = ['/' + address.split('/', 3)[3] for address in await ProxyFlowRepository(session).signed_in_api_of(config['url'], API_ADDRESSES)]

            if 'xxe' in config.get('engines', []):
                context.inputs['xml_points'] = await ProxyFlowRepository(session).xml_requests_of(config['url'], 25)

            engines = self._registry.pipeline(sorted(config.get('engines', []), key=lambda name: name == 'research'))

            if self.research is not None:
                work = Site(
                    scan_id    = scan.id,
                    target_id  = target.id,
                    url        = config['url'],
                    bounds     = bounds,
                    gate       = state.go.wait,
                    pace       = pace,
                    profile_id = int(account) if account else None,
                    headers    = given,
                    timeout    = int(http_options.get('timeout', 15)),
                    agent      = scan.agent_id is not None or scan.triggered_by == 'agent',
                    unattended = bool(config.get('research', {}).get('unattended')),
                    seen       = traffic.flow,
                    avoid      = http.avoid,
                    oob        = self.oob if self.oob is not None and self.oob.available else None,
                )
                context.inputs['research'] = partial(self.research.run, work)

            if 'signature' in config.get('engines', []):
                context.inputs['signatures'] = await self._prepare_signatures(session, config, state)
                context.inputs['oob'] = self.oob

            if watch is not None:
                context.inputs['watch'] = watch
                await watch.learn(await self._signed_in_pages(session, profile_id, config['url']))

            for engine in engines:
                traffic.stage = engine.name
                await self._log(state, 'info', f'Stage: {engine.title}')
                summary[engine.name] = await self._run_stage(engine, context, watch)

                if engine.name == 'crawler':
                    traffic.takes(context.base_url, context.consume('endpoints'))

            if history is not None:
                await history.flush()

            if http.refusal is not None:
                raise TestingRefused(http.refusal)

            await self._count_signature_runs(session, context.inputs.get('signatures', []), state)
            await session.commit()

            if http.outside_hosts:
                summary['blocked_hosts'] = sorted(http.outside_hosts)
                await self._log(state, 'warn', f'Refused {len(http.outside_hosts)} host(s) outside this scan')

            if http.off_port:
                summary['off_port'] = sorted(http.off_port)
                await self._log(state, 'warn', f'Did not follow a redirect to another port: {", ".join(sorted(http.off_port))}')

            summary['authenticated'] = bool(http.with_session)

            if not http.with_session and closed - answered:
                count = summary['needs_sign_in'] = len(closed - answered)
                await self._log(state, 'warn', f'{count} {"address" if count == 1 else "addresses"} asked for a sign-in and this scan had none: choose a saved account in New scan to test behind it')

            completed = True
            await self._log(state, 'info', f'Testing done: {len(state.confirmed_ids)} finding(s) so far')

        except asyncio.CancelledError:
            interrupted = True

            if state.cancel_requested:
                scan.cancel()
                await self._log(state, 'warn', 'Scan cancelled')

            else:
                scan.fail('Interrupted: Phantom stopped while the scan was running')

        except Exception as error:
            if not isinstance(error, ScanStopped):
                logger.exception('Scan %s failed', scan.id)

            scan.fail(str(error) or error.__class__.__name__)
            summary['execution_error_stage'] = traffic.stage or 'setup'
            await self._log(state, 'error', f'Scan failed: {error}')

            if isinstance(error, TestingRefused) and self.engagement is not None:
                await self.engagement.record(workspace, 'scan', config['url'], Refusal('scan_stopped', f'Stopped a running scan: {error.reason}'))

            if isinstance(error, SessionRejected):
                summary['session_rejected'] = True
                if account is not None:
                    await self._expire_profile(account, str(error))

        finally:
            state.take_session = None
            await ended(following)
            await http.close()

            if stranger is not None:
                await stranger.close()

            if http.avoid:
                summary['ends_session'] = sorted(http.avoid)[:STORED_ENDERS]

            if history is not None:
                await history.close()
                summary['recorded_requests'] = history.recorded

                if history.lost:
                    summary['lost_requests'] = history.lost
                    await self._log(state, 'error', f'{history.lost} requests could not be written to the history; they were sent all the same')

                if history.dropped:
                    await self._log(state, 'warn', f'History holds the first {history.recorded} requests; {history.dropped} more were not recorded')

            await traffic.close()
            summary['traffic'] = traffic.snapshot(STORED_REQUESTS)
            summary['request_metrics'] = traffic.coverage.summary()
            if state.signature_preparation:
                summary['signature_preparation'] = state.signature_preparation

            if http.tls_failures:
                summary['tls_failures'] = dict(sorted(http.tls_failures.items()))

                for message in summary['tls_failures'].values():
                    await self._log(state, 'warn', message)

            summary['log'] = list(state.log)[-STORED_LOG_LIMIT:]
            summary['observed'] = state.observed
            scan.result_summary = dict(summary)
            scan.findings_count = len(state.confirmed_ids)
            target.last_scanned_at = datetime.now(timezone.utc)

            if state.confirmed_ids and target.status == TargetStatus.ACTIVE:
                target.status = TargetStatus.VULNERABLE

            # Commit before the authorization sweep: it needs the SQLite write
            # lock, and the scan must not look finished before the sweep is.
            await session.commit()

            if completed:
                access = await self._run_access_sweep(state, config, target)

                if access is not None and access.get('status') == 'skipped':
                    summary['access_skipped'] = access['reason']
                elif access is not None:
                    summary['access'] = access
                    summary['observed'] = state.observed

                scan.complete()
                confirmed = len(state.confirmed_ids)
                scan.findings_count = confirmed
                scan.result_summary = dict(summary)
                coverage = scan.coverage()
                if coverage and coverage['reasons']:
                    outcome = coverage['outcome'].replace('_', ' ')
                    reasons = ', '.join(reason.replace('_', ' ') for reason in coverage['reasons'])
                    await self._log(state, 'warn', f'Coverage outcome: {outcome} ({reasons})')
                reconfirmed = confirmed - state.findings
                tail = f' ({reconfirmed} already tracked)' if reconfirmed > 0 else ''
                await self._log(state, 'info', f'Scan completed: {confirmed} finding(s), {state.findings} new{tail}')

                summary['log'] = list(state.log)[-STORED_LOG_LIMIT:]
                scan.result_summary = dict(summary)

                if state.confirmed_ids and target.status == TargetStatus.ACTIVE:
                    target.status = TargetStatus.VULNERABLE

                await session.commit()

            await self._announce_scan(scan)
            await self._announce_target(session, target)
            await notice_scan(session, self._bus, scan, target.identifier, state.observed, state.findings)

        if interrupted and not state.cancel_requested:
            raise asyncio.CancelledError

    @staticmethod
    async def _run_stage(engine: Any, context: ScanContext, watch: Optional[SessionWatch]) -> Any:
        """
        Run one stage and follow its session. The crawler checks after
        every page itself, and the research chooses its own accounts.
        """

        if watch is None or engine.name == 'research':
            return await engine.run(context)

        when = f' during the stage {engine.title}'

        if engine.name == 'crawler':
            result = await engine.run(context)
            await watch.check(when)

            return result

        done = asyncio.Event()
        checks = asyncio.create_task(watch.during(when, done))

        try:
            result = await engine.run(context)
            done.set()
            await checks

            return result

        finally:
            await ended(checks)

    async def _profile(self, session: AsyncSession, profile_id: Optional[int]) -> Tuple[Optional[ProfileValues], bool]:
        """
        The decrypted session account a scan signs in with.

        Returns:
            The account's values (None without one), and whether the
            chosen account no longer exists.
        """

        if not profile_id or self.settings is None:
            return None, False

        try:
            return await SessionProfileService(session, self._bus, self.settings).values(int(profile_id)), False

        except NotFoundError:
            return None, True

    async def _signed_in_pages(self, session: AsyncSession, profile_id: Optional[int], url: str) -> List[str]:
        """
        Addresses that are likely to tell a signed-in visitor from a
        stranger: the account's check request, then what the site's API
        answered to the user's own signed-in requests.
        """

        row = await session.get(SessionProfile, int(profile_id)) if profile_id else None
        checked = [row.check['url']] if row is not None and row.check and row.check.get('method', 'GET') == 'GET' else []

        return [*checked, *await ProxyFlowRepository(session).signed_in_api_of(url, MAX_TRIES // 2)]

    async def _renewal(self, session: AsyncSession, profile_id: Optional[int]) -> Optional[Callable[[], Any]]:
        """
        How the account signs in again: its login recipe, once the user
        has run it themself. None without one.
        """

        if not profile_id or self.settings is None:
            return None

        row = await session.get(SessionProfile, int(profile_id))

        if row is None or not row.login or row.login_ran_at is None:
            return None

        async def renew() -> Optional[ProfileValues]:
            async with self._session_factory() as fresh:
                service = SessionLoginService(fresh, self._bus, self.settings)
                ran = await service.run(int(profile_id), scheduled=True)

                return await service.values(int(profile_id)) if ran.ok else None

        return renew

    async def _expire_profile(self, profile_id: int, reason: str) -> None:
        """
        Mark a session account expired after a scan stopped because the
        site kept refusing it.
        """

        try:
            async with self._session_factory() as session:
                await SessionProfileService(session, self._bus, self.settings).mark(int(profile_id), 'expired', f'A scan was refused: {reason[:200]}')

        except Exception:
            logger.warning('Could not mark session account %s expired', profile_id, exc_info=True)

    async def _abandon(self, scan_id: int, state: RunState, reason: str = 'Interrupted: Phantom stopped') -> None:
        """
        Make sure a scan interrupted before or during its claim, or whose
        own session failed while it was being saved, ends in a terminal
        state. The write is tried again when the database is busy.

        Args:
            scan_id: Scan primary key.
            state: Run state of the scan.
            reason: Why it failed, when the user did not cancel it.
        """

        for attempt in range(ABANDON_ATTEMPTS):
            try:
                await self._write_abandoned(scan_id, state, reason)

                return

            except SQLAlchemyError:
                logger.warning('Could not end scan %s (attempt %d)', scan_id, attempt + 1, exc_info=True)
                await asyncio.sleep(ABANDON_PAUSE * (attempt + 1))

    async def _write_abandoned(self, scan_id: int, state: RunState, reason: str) -> None:
        """
        One try at writing the terminal state of an abandoned scan.
        """

        status = ScanStatus.CANCELLED if state.cancel_requested else ScanStatus.FAILED

        async with self._session_factory() as session:
            await session.execute(
                update(Scan)
                .where(Scan.id == scan_id, Scan.status.in_(ACTIVE_STATUSES))
                .values(
                    status        = status,
                    completed_at  = datetime.now(timezone.utc),
                    error_message = None if state.cancel_requested else reason,
                )
            )

            await session.commit()

            scan = await ScanRepository(session).get_with_target(scan_id)

            if scan is not None:
                await self._announce_scan(scan)

    async def _prepare_signatures(
        self,
        session: AsyncSession,
        config:  Dict[str, Any],
        state:   RunState,
    ) -> List[Dict[str, Any]]:
        """
        Select and compile the signatures a scan should run.

        Args:
            session: Database session.
            config: Scan configuration.
            state: Run state used for logging.

        Returns:
            Prepared entries with signature primary key and definition.
        """

        options = config.get('signatures', {})
        wanted_ids = set(options.get('ids') or [])
        wanted_tags = set(options.get('tags') or [])
        wanted_severities = {str(s).lower() for s in options.get('severities') or []}

        candidates: List[Signature] = await SignatureRepository(session).search(active=True)
        prepared: List[Dict[str, Any]] = []
        loaded: Dict[int, Optional[List[str]]] = {}
        counts = state.signature_preparation = {'selected': 0, 'invalid': 0, 'missing_collection': 0}

        for number, signature in enumerate(candidates):
            if number % 50 == 0:
                await asyncio.sleep(0)

            if wanted_ids and signature.signature_id not in wanted_ids:
                continue

            if wanted_tags and not wanted_tags.intersection(signature.tags or []):
                continue

            if wanted_severities and signature.severity not in wanted_severities:
                continue

            counts['selected'] += 1
            compiled = compile_signature(signature.template)

            if not compiled.is_valid:
                counts['invalid'] += 1
                await self._log(state, 'warn', f'Skipping invalid signature {signature.signature_id}')
                continue

            definition = await self._resolve_payload_refs(session, signature.signature_id, compiled.definition, state, loaded)

            if definition is None:
                counts['missing_collection'] += 1
            else:
                prepared.append({'pk': signature.id, 'builtin': signature.source == SignatureSource.BUILTIN and not is_community(signature.source_path), 'definition': definition})

        return prepared

    async def _resolve_payload_refs(
        self,
        session:    AsyncSession,
        name:       str,
        definition: Dict[str, Any],
        state:      RunState,
        loaded:     Dict[int, Optional[List[str]]],
    ) -> Optional[Dict[str, Any]]:
        """
        Put the values of referenced payload collections (`collection:<id>`)
        in a signature, reading each collection once per scan. Only the
        scan's own workspace collections and global ones are reachable.

        Returns:
            The resolved definition, or None (logged) when a reference
            points at a missing or unreachable collection.
        """

        refs = collection_refs(definition)

        for collection_id in refs - loaded.keys():
            collection = await PayloadCollectionRepository(session).get(collection_id)

            if collection is None or collection.archived_at is not None:
                loaded[collection_id] = None
                continue

            rows = await PayloadItemRepository(session).value_page(collection_id, None, MAX_REF_VALUES)
            loaded[collection_id] = [value for _, _, value in rows]

            if (collection.item_count or 0) > MAX_REF_VALUES:
                await self._log(state, 'warn', f'Payload collection {collection.name} has {collection.item_count} values; signatures use the first {MAX_REF_VALUES}')

        missing = sorted(ref for ref in refs if loaded.get(ref) is None)

        if missing:
            await self._log(state, 'warn', f'Skipping signature {name}: payload collection {", ".join(map(str, missing))} is not available in this workspace')

            return None

        return resolve(definition, {ref: loaded[ref] or [] for ref in refs}) if refs else definition

    @staticmethod
    async def _count_signature_runs(
        session:  AsyncSession,
        prepared: List[Dict[str, Any]],
        state:    RunState,
    ) -> None:
        """
        Increment execution and success counters of the signatures a scan ran.

        Args:
            session: Database session of the scan.
            prepared: Signatures that were executed.
            state: Run state holding the signatures that matched.
        """

        executed = [entry['pk'] for entry in prepared]

        if not executed:
            return

        await session.execute(
            update(Signature)
            .where(Signature.id.in_(executed))
            .values(execution_count=Signature.execution_count + 1)
        )

        if state.matched_signatures:
            await session.execute(
                update(Signature)
                .where(Signature.id.in_(state.matched_signatures))
                .values(success_count=Signature.success_count + 1)
            )

    async def _run_access_sweep(self, state: RunState, config: Dict[str, Any], target: Target) -> Optional[Dict[str, Any]]:
        """
        Replay the target's captured requests across the workspace's saved
        accounts and record authorization leaks, using the same engine as
        the Access check tool. Skipped when no accounts are set up or the
        scan turns it off. A sweep that fails never fails the scan.

        Args:
            state: Run state of the scan.
            config: Scan configuration.
            target: Scanned target.

        Returns:
            {'status': 'ran', 'check_id', 'findings', 'new'} when a sweep
            ran, {'status': 'skipped', 'reason'} when it could not (no saved
            account, or no captured request for the target to replay), or
            None when access control is turned off for this scan.
        """

        runtime = getattr(self, 'access', None)

        if not config.get('access', {}).get('enabled', True):
            return None
        if runtime is None:
            await self._log(state, 'warn', 'Access control did not run: runtime unavailable')
            return {'status': 'skipped', 'reason': 'runtime_unavailable'}

        from app.services.access.service import AccessService

        # Hold the reported progress below done while the sweep runs, so the
        # bar does not read 100% for the seconds it takes after signatures.
        await self._progress(state, 'authorization', 0, 1, force=True)

        try:
            async with self._session_factory() as session:
                prior = {row for (row,) in (await session.execute(select(Finding.id).where(Finding.target_id == target.id))).all()}
                result = await AccessService(session, self._bus, runtime).sweep(hosts={target.identifier}, scan_id=state.scan_id, pace=pace_of(config.get('http', {}).get('requests_per_second')), gateway=config.get('http', {}).get('headers') or {})

        except Exception as error:
            logger.exception('Authorization sweep failed for scan %s', state.scan_id)
            await self._log(state, 'warn', f'Authorization sweep could not run: {error.__class__.__name__}: {error}')

            return {'status': 'stopped', 'reason': 'execution_error'}

        finally:
            await self._progress(state, 'authorization', 1, 1)

        if result.get('skipped'):
            await self._log(state, 'info', f'Access control did not run: {result["skipped"].replace("_", " ")}')

            return {'status': 'skipped', 'reason': result['skipped']}

        if result.get('error'):
            await self._log(state, 'warn', f'Access control stopped early: {result["error"]}')

        ids = set(result['finding_ids'])
        new = len(ids - prior)
        state.confirmed_ids |= ids
        state.findings += new
        await self._observe_findings(state, ids)

        await self._log(state, 'finding', f'Authorization sweep recorded {len(ids)} finding(s), {new} new (access check #{result["check_id"]})')

        return {'status': 'stopped' if result.get('error') else 'ran', 'reason': result.get('error'), 'check_id': result['check_id'], 'findings': len(ids), 'new': new}

    async def _observe_findings(self, state: RunState, ids: Set[int]) -> None:
        """
        Keep the findings of the authorization sweep among what the scan
        observed, so they are listed and compared like any other.

        Args:
            state: Run state of the scan.
            ids: Findings the sweep recorded or saw again.
        """

        async with self._session_factory() as session:
            rows = (await session.execute(select(Finding).where(Finding.id.in_(ids)).order_by(Finding.id))).scalars().all()

        for row in rows[:max(0, MAX_OBSERVED - len(state.observed))]:
            state.observed.append({'signature_pk': None, 'title': row.title, 'severity': row.severity.value, 'url': row.affected_url, 'finding_id': row.id})

    async def _record_finding(self, state: RunState, target_id: int, report: FindingReport) -> Optional[int]:
        """
        Persist a finding reported by an engine in its own session.

        Args:
            state: Run state of the scan.
            target_id: Scanned target.
            report: Finding produced by the engine.

        Returns:
            Its id, or None when the user dismissed it before.
        """

        values = {
            'title':              report.title,
            'severity':           report.severity,
            'affected_url':       report.affected_url,
            'affected_parameter': report.affected_parameter,
            'description':        report.description,
            'remediation':        report.remediation,
            'cwe_id':             report.cwe_id,
            'evidence':           report.evidence,
            'confidence':         report.confidence,
        }

        # Serialise recording so that two signatures matching the same
        # weakness at the same place in parallel cannot both pass the
        # duplicate check and each create a finding: the count a scan
        # reports must not depend on how its requests race.
        async with state.record_lock:
            async with self._session_factory() as session:
                record = await FindingService(session, self._bus).record_from_engine(
                    target_id    = target_id,
                    scan_id      = state.scan_id,
                    signature_id = report.signature_pk,
                    values       = values,
                )

        if report.signature_pk is not None:
            state.matched_signatures.add(report.signature_pk)

        if len(state.observed) < MAX_OBSERVED:
            state.observed.append({'signature_pk': report.signature_pk, 'title': record.finding.title if record.finding is not None else report.title, 'severity': record.finding.severity if record.finding is not None else report.severity, 'url': report.affected_url, 'finding_id': record.finding_id})

        if record.finding is not None:
            state.confirmed_ids.add(record.finding.id)

        if record.created:
            state.findings += 1
            await self._log(state, 'finding', f'[{report.severity}] {report.title} at {report.affected_url or "-"}')

        return record.finding.id if record.finding is not None else None

    async def _log(self, state: RunState, level: str, text: str) -> None:
        """
        Record and broadcast one activity line.

        Args:
            state: Run state of the scan.
            level: info | warn | error | finding.
            text: Message.
        """

        line = {'ts': time.time(), 'level': level, 'text': text}
        state.log.append(line)

        await self._bus.emit('scan.log', {'scan_id': state.scan_id, **line})

    async def _progress(self, state: RunState, stage: str, done: int, total: int, force: bool = False) -> None:
        """
        Record progress and broadcast it at most every PROGRESS_INTERVAL; at
        once while paused, when no later event would correct it.

        Args:
            state: Run state of the scan.
            stage: Engine name.
            done: Units completed.
            total: Units planned.
            force: Broadcast now even mid-interval, for a stage boundary a
                client must see at once.
        """

        state.progress[stage] = {'done': done, 'total': total}
        now = time.monotonic()

        if not force and not state.paused and done < total and now - state.last_progress_emit < PROGRESS_INTERVAL:
            return

        state.last_progress_emit = now

        await self._bus.emit(
            'scan.progress',
            {'scan_id': state.scan_id, 'stage': stage, 'done': done, 'total': total},
        )

    async def _announce_target(self, session: AsyncSession, target: Target) -> None:
        """
        Broadcast a target whose scan state (last scan, status) changed.

        Args:
            session: Database session of the scan.
            target: Scanned target.
        """

        result = await TargetService(session, self._bus).read(target)

        await self._bus.emit('target.updated', result.model_dump(mode='json'))

    async def _announce_scan(self, scan: Scan) -> None:
        """
        Broadcast the current representation of a scan.

        Args:
            scan: Scan entity with its target loaded.
        """

        await self._bus.emit(
            'scan.updated',
            ScanRead.from_entity(scan).model_dump(mode='json'),
        )
