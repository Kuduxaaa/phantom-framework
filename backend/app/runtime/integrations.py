"""
Listening to Slack and Linear (`docs/design/integrations.md`).

Phantom connects outwards only: a WebSocket to Slack (Socket Mode) and a
question to Linear every `POLL_SECONDS`. Nothing is opened while a service
is not connected, paused, or has no channel, team or model. What is heard
waits in a short queue that `WORKERS` tasks answer from.
"""

import asyncio
import json
import time

from typing import Any, Awaitable, Callable, Dict, FrozenSet, Optional, Set, Tuple

import aiohttp

from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.config import Settings
from app.core.events import EventBus
from app.core.exceptions import ProviderFailedError
from app.core.integrations import linear, slack
from app.core.integrations.questions import Question
from app.repositories.integration import IntegrationRepository
from app.services.integrations.answers import NOT_NOW, SILENT, Answers, Taken
from app.services.integrations.clients import Endpoint, LinearClient, SlackClient, endpoint, problem
from app.services.integrations.issues import sync_closed
from app.services.integrations.service import EVENT, secrets_of, waits_for
from app.utils.logger import logger


POLL_SECONDS = 20.0

SYNC_SECONDS = 300.0

LOOK_BACK = '-PT5M'

HELLO_SECONDS = 30.0

FIRST_WAIT = 2.0

LONGEST_WAIT = 300.0

WORKERS = 2

WAITING = 20


class Link:
    """
    One service as it stands now.

    Attributes:
        state: `connecting`, `listening` or `error`.
        error: What is wrong, in words for the user.
        code: The same for a program (`clients.problem`).
        changed: Set when the user changed the connection.
    """

    def __init__(self) -> None:
        self.state = 'connecting'
        self.error: Optional[str] = None
        self.code: Optional[str] = None
        self.changed = asyncio.Event()


class IntegrationRuntime:
    """
    The listeners of this process and the answers they lead to.

    Attributes:
        endpoints: Services reached somewhere else than at their public
            address (tests).
        poll_seconds: Wait between two looks for new comments in Linear.
        sync_seconds: Wait between two looks at which issues are closed.
    """

    def __init__(self, session_factory: async_sessionmaker[AsyncSession], bus: EventBus, settings: Settings, providers: Any, agents: Any, safety: Any):
        self.endpoints: Dict[str, Endpoint] = {}
        self.poll_seconds = POLL_SECONDS
        self.sync_seconds = SYNC_SECONDS
        self.links = {'slack': Link(), 'linear': Link()}
        self.answers = Answers(session_factory, bus, settings, providers, agents, safety, self.endpoint)
        self._sessions = session_factory
        self._bus = bus
        self._settings = settings
        self._providers = providers
        self._queue: 'asyncio.Queue[Taken]' = asyncio.Queue()
        self._notes: Set['asyncio.Task[None]'] = set()

    def endpoint(self, kind: str) -> Endpoint:
        """
        Where a service is reached.
        """

        refused: FrozenSet[int] = self._providers.state.refused_ports()

        return self.endpoints.get(kind) or endpoint(kind, refused)

    def state(self, kind: str) -> Tuple[str, Optional[str], Optional[str]]:
        """
        How listening to a service goes, and what is wrong.
        """

        link = self.links[kind]

        return link.state, link.error, link.code

    def refresh(self, kind: str) -> None:
        """
        Take up a changed connection.
        """

        link = self.links[kind]
        link.state, link.error, link.code = 'connecting', None, None
        link.changed.set()

    async def mark(self, kind: str, state: str, error: Optional[ProviderFailedError] = None) -> None:
        """
        Note how listening goes; the interface hears of a change.
        """

        link = self.links[kind]
        now = (state, error.message, problem(error)) if error is not None else (state, None, None)

        if (link.state, link.error, link.code) != now:
            link.state, link.error, link.code = now
            await self._bus.emit(EVENT, {'kind': kind})

    async def follow(self, kind: str) -> None:
        """
        Listen to a service for as long as it is set up, until cancelled.
        """

        link = self.links[kind]
        listen = {'slack': self.hear_slack, 'linear': self.poll_linear}[kind]
        wait = FIRST_WAIT

        while True:
            link.changed.clear()
            error = None

            try:
                secrets, account_id, places = await self.setup(kind)

                if secrets is None:
                    await link.changed.wait()

                else:
                    await self.until_changed(link, listen(secrets, account_id, places))

            except ProviderFailedError as failed:
                error = failed

            except Exception as failed:
                logger.exception('Listening to %s failed', kind)
                error = ProviderFailedError(f'Phantom failed ({type(failed).__name__})', code='internal')

            if link.changed.is_set():
                wait = FIRST_WAIT

                continue

            if error is None or link.state == 'listening':
                wait = FIRST_WAIT

            await self.mark(kind, 'connecting' if error is None else 'error', error)

            try:
                await asyncio.wait_for(link.changed.wait(), wait)

            except asyncio.TimeoutError:
                wait = min(wait * 2, LONGEST_WAIT) if error is not None else wait

    async def setup(self, kind: str) -> Tuple[Optional[Dict[str, str]], str, Tuple[str, ...]]:
        """
        The tokens, workspace and places to listen with; no tokens when
        there is nothing to listen to.
        """

        async with self._sessions() as session:
            row = await IntegrationRepository(session).of(kind)

            if row is None or waits_for(row) is not None:
                return None, '', ()

            return secrets_of(row, self._settings), row.account_id, tuple(place['id'] for place in row.places)

    @staticmethod
    async def until_changed(link: Link, listening: Awaitable[None]) -> None:
        """
        Listen until it ends or the user changes the connection.
        """

        job = asyncio.ensure_future(listening)
        change = asyncio.ensure_future(link.changed.wait())

        try:
            await asyncio.wait({job, change}, return_when=asyncio.FIRST_COMPLETED)

            if job.done():
                job.result()

        finally:
            for task in (job, change):
                task.cancel()

            await asyncio.gather(job, change, return_exceptions=True)

    async def hear_slack(self, secrets: Dict[str, str], team_id: str, _places: Tuple[str, ...]) -> None:
        """
        One Socket Mode connection, until Slack ends it. Slack renews each
        one after a while; that is no failure.
        """

        async with SlackClient(self.endpoint('slack')).listen(secrets['app']) as opened:
            greeted = False

            while True:
                try:
                    message = await opened.receive(timeout=None if greeted else HELLO_SECONDS)

                except asyncio.TimeoutError as error:
                    raise ProviderFailedError('Slack did not greet the connection') from error

                if message.type is not aiohttp.WSMsgType.TEXT:
                    if greeted:
                        return

                    raise ProviderFailedError('Slack closed the connection')

                try:
                    envelope = linear.record(json.loads(message.data))

                except ValueError:
                    continue

                kind = envelope.get('type')

                if kind == 'hello':
                    greeted = True
                    await self.mark('slack', 'listening')

                elif kind == 'disconnect':
                    if envelope.get('reason') == 'link_disabled':
                        raise ProviderFailedError('Socket Mode is turned off for the Slack app', code='bad_request')

                    return

                elif isinstance(envelope.get('envelope_id'), str):
                    said = await self.envelope(envelope, team_id)
                    answer = {'envelope_id': envelope['envelope_id']}
                    await opened.send_json({**answer, 'payload': {'response_type': 'ephemeral', 'text': said}} if said else answer)

    async def envelope(self, envelope: Dict[str, Any], team_id: str) -> Optional[str]:
        """
        Take what an envelope asks.

        Returns:
            What to tell the person at once, for a slash command.
        """

        payload = linear.record(envelope.get('payload'))

        if envelope.get('type') == 'events_api':
            question = slack.mention(payload, team_id)

            if question is not None:
                await self.receive(question)

            return None

        if envelope.get('type') != 'slash_commands':
            return None

        question = slack.command(payload, envelope['envelope_id'], team_id)

        if question is None:
            return slack.USAGE

        taken = await self.receive(question, tell=False)

        if taken is None or taken.refused in SILENT:
            return slack.NOT_HERE

        return NOT_NOW if taken.refused else slack.LOOKING

    async def poll_linear(self, secrets: Dict[str, str], _account_id: str, places: Tuple[str, ...]) -> None:
        """
        Ask Linear for new comments that mention Phantom, again and again,
        and now and then which of the issues made here are closed.
        """

        client = LinearClient(self.endpoint('linear'))
        synced = float('-inf')

        while True:
            found = [linear.question(comment) for comment in await client.pages(secrets['key'], linear.MENTIONS, 'comments', teams=list(places), since=LOOK_BACK)]
            await self.mark('linear', 'listening')

            for question in reversed(await self.answers.unseen([question for question in found if question is not None])):
                await self.receive(question)

            if time.monotonic() - synced >= self.sync_seconds:
                synced = time.monotonic()

                try:
                    async with self._sessions() as session:
                        if await sync_closed(session, client, secrets['key'], places):
                            await self._bus.emit(EVENT, {'kind': 'linear'})

                except ProviderFailedError as error:
                    logger.warning('The state of the Linear issues could not be read: %s', error.message)

            await asyncio.sleep(self.poll_seconds)

    async def receive(self, question: Question, tell: bool = True) -> Optional[Taken]:
        """
        Store a question and queue it, both or neither: a change of the
        connection ends the listening at any moment.

        Args:
            question: What was asked.
            tell: Say there that it is not answered now.
        """

        return await asyncio.shield(self._receive(question, tell))

    async def _receive(self, question: Question, tell: bool) -> Optional[Taken]:
        taken = await self.answers.take(question, self._queue.qsize() < WAITING)

        if taken is None:
            return None

        if taken.refused is None:
            self._queue.put_nowait(taken)

        elif tell and taken.refused not in SILENT:
            note = asyncio.ensure_future(self.answers.tell(question, NOT_NOW))
            self._notes.add(note)
            note.add_done_callback(self._notes.discard)

        return taken

    async def work(self) -> None:
        """
        Answer what waits, a few at a time, until cancelled.
        """

        await self.answers.abandon()

        async with asyncio.TaskGroup() as group:
            for _ in range(WORKERS):
                group.create_task(self._worker())

    async def _worker(self) -> None:
        while True:
            taken = await self._queue.get()

            try:
                await self.answers.answer(taken)

            except Exception:
                logger.exception('How question %d ended could not be stored', taken.id)


def listeners(runtime: IntegrationRuntime) -> Dict[str, Callable[[], Awaitable[None]]]:
    """
    The background jobs of the integrations by name.
    """

    return {
        'slack':               lambda: runtime.follow('slack'),
        'linear':              lambda: runtime.follow('linear'),
        'integration-answers': runtime.work,
    }
