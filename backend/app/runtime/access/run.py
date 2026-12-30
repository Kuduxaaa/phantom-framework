"""
One run of an access check.

A plan of rows is already stored (`AccessCheck`, `AccessRow`). The run
walks them row by row at the check's rate, and for each row sends the
request as its owner (a fresh baseline, so a session that changed since
capture is compared fairly), once more as the owner to learn which
facts of that answer change by themselves, then as every other account
and signed out. Each answer is judged against the baseline and the row
is written with its cells and its state. One `access.row` event per row
keeps the interface live; `access.updated` carries the counts.

A scan can add a header to every request to get past a gateway. One that
is named like a login is taken out with the logins, so an owner refused
without it is asked once more with it, and only when the header by itself
opens nothing: then it is no login, and the whole row is sent with it.

Stopping: a cancel ends the walk and marks the check cancelled; the
emergency stop or the engagement rules end it stopped; a restart leaves
it running until recovery marks it stopped. Rows already written are
kept, so a check can be read whatever ends it.
"""

import asyncio

from typing import Any, Dict, List, Optional

from app.core.pacing import Pace
from app.core.access.content import Answer, Content, read_content
from app.core.access.judge import SIGNED_OUT, difference, judge, owner_unknown, row_change, row_facts, row_score, row_state, state_counts, to_sign_in, usable
from app.core.access.limits import RATE_LIMIT_WAIT, ROW_CONCURRENCY
from app.models import AccessRow, AccessStatus, ProxyFlow
from app.repositories import AccessCheckRepository, AccessRowRepository
from app.runtime.access.sender import Halted, Sender
from app.runtime.intruder.rate import TokenBucket
from app.services.session_profile_service import SessionProfileService
from app.utils.logger import logger


STOP_REASON = 'The workstation stopped while the check was running'

REFUSED = frozenset({401, 403})

_STATES = frozenset({'exposed', 'open', 'generic', 'unclear', 'protected', 'public', 'expected'})


class AccessRun:
    """
    The execution of one access check.

    Attributes:
        check_id: Check primary key.
        task: The run's task.
        reason: Why it stops (`cancel`, `shutdown`, `halted`), or None.
        pace: Waited for before every request, when a scan it belongs to
            is limited to so many a second.
        gateway: Names of the headers that scan adds to every request.
    """

    def __init__(self, session_factory, bus, settings, safety, engagement, api_prefix: str, check_id: int, agent: bool):
        self._session_factory = session_factory
        self._bus = bus
        self._settings = settings
        self._safety = safety
        self._engagement = engagement
        self._api_prefix = api_prefix
        self._agent = agent

        self.check_id = check_id
        self.task: Optional[asyncio.Task] = None
        self.reason: Optional[str] = None
        self.pace: Optional[Pace] = None
        self.gateway: List[str] = []

    def start(self) -> None:
        self.task = asyncio.create_task(self._main(), name=f'access-{self.check_id}')

    def stop(self, reason: str) -> None:
        if self.reason is None:
            self.reason = reason

            if reason in ('cancel', 'shutdown') and self.task is not None:
                self.task.cancel()

    async def _main(self) -> None:
        try:
            await self._run()

        except asyncio.CancelledError:
            await self._finish()
            raise

        except Exception as error:
            logger.exception('Access check %d failed', self.check_id)
            await self._fail(f'{error.__class__.__name__}: {error}')

    async def _load(self):
        """
        The check, its rows still waiting, the account values and labels.
        """

        async with self._session_factory() as session:
            check = await AccessCheckRepository(session).get(self.check_id)

            if check is None or check.status != AccessStatus.RUNNING.value:
                return None

            rows = await AccessRowRepository(session).of(self.check_id)
            service = SessionProfileService(session, self._bus, self._settings)
            values: Dict[str, Any] = {}
            extra: set = set()

            for account in check.accounts:
                if account.get('profile_id') is not None:
                    try:
                        profile = await service.values(account['profile_id'])

                    except Exception:
                        profile = None

                    values[account['key']] = profile

                    if profile is not None:
                        extra.update(name.lower() for name, _value in profile.headers)
                        extra.add('cookie')

            keys = [account['key'] for account in check.accounts]

            return check, rows, values, keys, sorted(extra)

    async def _run(self) -> None:
        loaded = await self._load()

        if loaded is None:
            return

        check, rows, values, keys, extra = loaded
        trusted = check.options.get('trusted') or []
        rate = float(check.options.get('rate') or 5.0)
        bucket = TokenBucket(rate)
        sender = Sender(self._session_factory, self._bus, self._safety, self._engagement, self._api_prefix, self._agent, extra, self.pace, self.gateway)
        waiting = [row for row in rows if row.state == 'waiting']
        done = len(rows) - len(waiting)

        for row in waiting:
            if self.reason is not None:
                await self._finish()

                return

            try:
                await self._row(check, row, values, keys, trusted, sender, bucket)

            except Halted as error:
                self.stop('halted')
                await self._finish(str(error))

                return

            done += 1
            await self._progress(done)

        await self._complete()

    async def _row(self, check, row: AccessRow, values: Dict[str, Any], keys: List[str], trusted: List[str], sender: Sender, bucket: TokenBucket) -> None:
        """
        Send one request as every account and write the verdicts. The owner
        is the row's own: one check can hold requests of several accounts.
        What a leak would matter is read from the answer that was compared,
        which is fresher than the captured one.
        """

        owner = row.owner if row.owner in keys else None

        async with self._session_factory() as session:
            flow = await session.get(ProxyFlow, row.flow_id)

        if flow is None:
            await self._write(row.id, {}, 'unclear', 0, False, note='gone')

            return

        owner_answer, owner_content, baseline_flow, unstable, through = await self._baseline(flow, owner, values.get(owner) if owner else None, sender, bucket)
        comparable = usable(owner_answer, owner_content)
        cells: Dict[str, Dict[str, Any]] = {}

        async def one(key: str) -> None:
            if key == owner:
                cells[key] = {'verdict': 'owner', 'status': owner_answer.status, 'size': owner_content.size, 'flow_id': baseline_flow}

                return

            await bucket.acquire()
            cells[key] = await self._cell(flow, key, values.get(key), owner_answer, owner_content, unstable, sender, through)

        slots = asyncio.Semaphore(ROW_CONCURRENCY)

        async def guarded(key: str) -> None:
            async with slots:
                await one(key)

        await asyncio.gather(*(guarded(key) for key in keys))

        facts = dict(row.facts)

        if comparable:
            facts = row_facts(flow.method, flow.path, flow.query, owner_content, bool(facts.get('signed_in'))).__dict__

        expected = bool(row.note == 'expected')
        state = row_state(facts, cells, owner, trusted, expected, comparable)
        score = row_score(state, facts, cells, owner, trusted)
        note = self._note(owner_answer, owner_content, comparable, row.note)

        if note is None and owner_unknown(facts, cells, owner, trusted):
            note = 'owner_unknown'

        await self._write(row.id, cells, state, score, comparable, baseline_flow=baseline_flow, status=owner_answer.status, size=owner_content.size, note=note, facts=facts, state_change=state)

    async def _baseline(self, flow: ProxyFlow, owner: Optional[str], values, sender: Sender, bucket: TokenBucket):
        """
        The answer the others are compared with, and the facts of it that
        change by themselves. The captured response is the baseline when
        the owner is unknown or its fresh answer is not usable. The last
        item says whether the row goes out with the gateway's headers.
        """

        captured = Answer(
            status    = flow.status_code,
            headers   = [tuple(pair) for pair in flow.response_headers or []],
            body      = flow.response_body or b'',
            size      = flow.response_size or 0,
            truncated = bool(flow.response_truncated),
            error     = flow.error,
        )
        captured_content = read_content(captured)

        if owner is None:
            return captured, captured_content, None, frozenset(), False

        await bucket.acquire()
        baseline_id, fresh = await sender.send(flow, owner, values)
        fresh_content = read_content(fresh)
        through = not usable(fresh, fresh_content) and await self._needs_gateway(flow, sender, bucket)

        if through:
            await bucket.acquire()
            baseline_id, fresh = await sender.send(flow, owner, values, through)
            fresh_content = read_content(fresh)

        if not usable(fresh, fresh_content):
            return captured, captured_content, baseline_id, frozenset(), False

        await bucket.acquire()
        _again_id, again = await sender.send(flow, owner, values, through)
        unstable = difference(fresh_content, read_content(again)) if usable(again, read_content(again)) else difference(fresh_content, captured_content)

        return fresh, fresh_content, baseline_id, unstable, through

    async def _needs_gateway(self, flow: ProxyFlow, sender: Sender, bucket: TokenBucket) -> bool:
        """
        Whether the gateway's headers may go with every account: the
        captured request has one, and alone, signed out, it is refused. A
        header that opens the page by itself is a login, and sending it as
        somebody else would show its data under their name.
        """

        if not any(name.lower() in sender.gateway for name, _value in flow.request_headers or []):
            return False

        await bucket.acquire()
        _flow_id, alone = await sender.send(flow, SIGNED_OUT, None, True)

        return alone.status in REFUSED or to_sign_in(alone)

    async def _cell(self, flow: ProxyFlow, key: str, values, owner_answer: Answer, owner_content: Content, unstable, sender: Sender, through: bool = False) -> Dict[str, Any]:
        """
        Send the request as one account and judge the answer.
        """

        flow_id, answer = await sender.send(flow, key, values, through)

        if answer.status == 429:
            await asyncio.sleep(RATE_LIMIT_WAIT)
            flow_id, answer = await sender.send(flow, key, values, through)

        content = read_content(answer)
        verdict = judge(owner_answer, owner_content, answer, content, unstable)

        return {
            'verdict':     verdict.verdict,
            'reason':      verdict.reason,
            'status':      answer.status,
            'size':        content.size if answer.body else None,
            'similarity':  verdict.similarity,
            'flow_id':     flow_id,
            'error':       answer.error,
        }

    def _note(self, owner_answer: Answer, owner_content: Content, comparable: bool, previous: Optional[str]) -> Optional[str]:
        """
        A short remark on how the row was compared.
        """

        if previous == 'expected':
            return 'expected'

        if not comparable:
            return 'no_baseline'

        if owner_content.kind == 'binary' and owner_answer.truncated:
            return 'truncated'

        return None

    async def _write(self, row_id: int, cells: Dict[str, Any], state: str, score: int, comparable: bool, **values: Any) -> None:
        async with self._session_factory() as session:
            repository = AccessRowRepository(session)
            row = await repository.get(row_id)

            if row is None:
                return

            if 'was' not in cells:
                for key, cell in cells.items():
                    before = (row.cells or {}).get(key, {}).get('verdict')

                    if before and before != 'waiting':
                        cell['was'] = before

            previous_state = row.change
            row.cells = cells or row.cells
            row.state = state
            row.score = score
            row.comparable = comparable
            row.change = row_change(previous_state if previous_state in _STATES else None, values.pop('state_change', state))

            for field, value in values.items():
                if field == 'baseline_flow':
                    row.baseline_flow_id = value

                elif field == 'status':
                    row.status_code = value

                elif value is not None or field == 'note':
                    setattr(row, field, value)

            await session.commit()
            data = {'check_id': self.check_id, 'row_id': row_id, 'state': state}

        await self._bus.emit('access.row', data)

    async def _progress(self, done: int) -> None:
        async with self._session_factory() as session:
            await AccessCheckRepository(session).set_values(self.check_id, sent=done)
            await session.commit()

        await self._announce('progress')

    async def _complete(self) -> None:
        await self._recount(AccessStatus.COMPLETED)

    async def _finish(self, error: Optional[str] = None) -> None:
        status = {'cancel': AccessStatus.CANCELLED, 'halted': AccessStatus.STOPPED, 'shutdown': AccessStatus.STOPPED}.get(self.reason or '', AccessStatus.STOPPED)
        await self._recount(status, error)

    async def _fail(self, error: str) -> None:
        await self._recount(AccessStatus.FAILED, error)

    async def _recount(self, status: AccessStatus, error: Optional[str] = None) -> None:
        async with self._session_factory() as session:
            repository = AccessCheckRepository(session)
            rows = await AccessRowRepository(session).of(self.check_id)
            counts = state_counts(row.state for row in rows)
            await repository.finish(self.check_id, status, counts=counts, error=error)
            await session.commit()

        await self._announce(status.value)

    async def _announce(self, action: str) -> None:
        async with self._session_factory() as session:
            check = await AccessCheckRepository(session).get(self.check_id)

        if check is not None:
            await self._bus.emit('access.updated', {
                'action': action,
                'check':  {'id': check.id, 'status': check.status, 'total': check.total, 'sent': check.sent, 'counts': check.counts, 'error': check.error},
            })
