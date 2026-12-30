"""
From a question in Slack or Linear to its answer there.

`take` decides whether a question is answered and stores it first, so
that nothing is answered twice. `answer` lets the model work on it with
functions that only read, cleans what it wrote, checks that the user
still wants answers there, and sends it.
"""

import asyncio

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, List, Optional, Sequence, Tuple

from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.config import Settings
from app.core.agents.principal import Principal, PrincipalKind
from app.core.clock import utc_now
from app.core.events import EventBus
from app.core.exceptions import ProviderFailedError
from app.core.integrations import linear, slack
from app.core.integrations.outgoing import Card, masked, outgoing, plain
from app.core.integrations.questions import Question, brief
from app.models import AgentConversation, AiProvider
from app.models.integration import Integration, IntegrationQuestion
from app.repositories.integration import IntegrationQuestionRepository, IntegrationRepository
from app.services.agents import AgentServices
from app.services.integrations.clients import LinearClient, SlackClient
from app.services.integrations.reading import Asked, cards
from app.services.integrations.service import EVENT, allows, secrets_of, waits_for
from app.utils.logger import logger


LONGEST_AGE = 300.0

ANSWER_SECONDS = 180.0

HOURLY = 30

HOUR = timedelta(hours=1)

EARLIER = 3

KEPT = 1_000

SORRY = 'Phantom could not answer this.'

NOT_NOW = 'Phantom is not answering right now.'

NOT_ALLOWED = 'The connection changed before the answer was ready'

SILENT = frozenset({'other_organisation', 'place_not_allowed'})
"""
Refusals nobody there is told about, so that Phantom gives nothing away
where the user did not allow it to speak.
"""


@dataclass(frozen=True)
class Taken:
    """
    A question that was stored.

    Attributes:
        id: Its row.
        question: What was asked.
        refused: Why it is not answered, None when it is.
    """

    id:       int
    question: Question
    refused:  Optional[str] = None


class UnknownDelivery(ProviderFailedError):
    """
    Raised when the service did not say whether it took an answer.
    """


class Answers:
    """
    Taking questions and answering them.

    Attributes:
        sessions, bus, settings, providers, agents, safety: The parts of the
            running workstation it uses.
        endpoint: Where a service is reached.
        since: When this run of Phantom began.
    """

    def __init__(self, sessions: async_sessionmaker[AsyncSession], bus: EventBus, settings: Settings, providers: Any, agents: Any, safety: Any, endpoint: Any):
        self.sessions = sessions
        self.bus = bus
        self.settings = settings
        self.providers = providers
        self.agents = agents
        self.safety = safety
        self.endpoint = endpoint
        self.since = utc_now()

    async def take(self, question: Question, room: bool) -> Optional[Taken]:
        """
        Store a question, once.

        Args:
            question: What was asked.
            room: Whether there is room for another one.

        Returns:
            The stored question; None when it was taken before, is too old,
            or nobody listens any more.
        """

        now = utc_now()

        if question.asked_at is not None and now.timestamp() - question.asked_at > LONGEST_AGE:
            return None

        async with self.sessions() as session:
            row = await IntegrationRepository(session).of(question.kind)

            if row is None or waits_for(row) is not None:
                return None

            asked = IntegrationQuestionRepository(session)
            place = next((item for item in row.places if item['id'] == question.place_id), None)
            refused = await self.refusal(asked, question, place, room, now)
            stored = IntegrationQuestion(
                kind        = question.kind,
                event_id    = question.event_id[:128],
                place_id    = question.place_id[:64],
                place_name  = place['name'] if place is not None else question.place_id[:200],
                thread      = question.thread[:64] if question.thread else None,
                asker       = question.asker[:200],
                private     = question.private,
                question    = '' if refused in SILENT else masked(question.text),
                state       = 'refused' if refused else 'answering',
                reason      = refused,
                finding_ids = [],
                asked_at    = now,
            )
            session.add(stored)

            try:
                await session.flush()

            except IntegrityError:
                return None

            await asked.prune(question.kind, KEPT, now - HOUR)
            await session.commit()
            taken = Taken(stored.id, question, refused)

        if refused is not None:
            await self.audit(taken, 'denied', refused)

        await self.bus.emit(EVENT, {'kind': question.kind})

        return taken

    async def refusal(self, asked: IntegrationQuestionRepository, question: Question, place: Optional[dict], room: bool, now: datetime) -> Optional[str]:
        """
        Why a question is not answered, None when it is.
        """

        if question.outsider:
            return 'other_organisation'

        if place is None:
            return 'place_not_allowed'

        if self.safety.halted:
            return 'emergency_stop'

        if not room:
            return 'busy'

        return 'hourly_limit' if await asked.taken_since(question.kind, now - HOUR) >= HOURLY else None

    async def unseen(self, questions: Sequence[Question]) -> List[Question]:
        """
        Those of the questions of one service that were not taken before.
        """

        if not questions:
            return []

        async with self.sessions() as session:
            known = set(await IntegrationQuestionRepository(session).known(questions[0].kind, [question.event_id for question in questions]))

        return [question for question in questions if question.event_id not in known]

    async def abandon(self) -> None:
        """
        Fail what an earlier run of Phantom left unanswered.
        """

        async with self.sessions() as session:
            for row in await IntegrationQuestionRepository(session).unfinished(self.since):
                row.state, row.reason, row.answered_at = 'failed', 'restart', utc_now()

            await session.commit()

    async def answer(self, taken: Taken) -> None:
        """
        Work out the answer and send it; when that fails, say only that it
        did. The reason stays in Phantom.
        """

        sorry = True

        try:
            reason = await self.attempt(taken)
            sorry = reason != 'emergency_stop'

        except UnknownDelivery as error:
            reason, sorry = f'{error.message}. The answer may have arrived', False

        except ProviderFailedError as error:
            reason = error.message

        except asyncio.CancelledError:
            await asyncio.shield(self.close(taken, 'failed', 'stopped'))

            raise

        except Exception as error:
            logger.warning('Question %d from %s could not be answered: %s', taken.id, taken.question.kind, type(error).__name__, exc_info=True)
            reason = f'Phantom failed ({type(error).__name__})'

        if reason is None:
            return

        await self.close(taken, 'failed', reason)

        if sorry:
            await self.tell(taken.question, SORRY)

    async def attempt(self, taken: Taken) -> Optional[str]:
        """
        Answer a question.

        Returns:
            Why it was not answered, None when it was.
        """

        if self.safety.halted:
            return 'emergency_stop'

        async with self.sessions() as session:
            row = await self.allowed(session, taken.question)
            provider = await session.get(AiProvider, row.provider_id) if row is not None else None

            if provider is None:
                return NOT_ALLOWED

            stored = await session.get(IntegrationQuestion, taken.id)
            asked = IntegrationQuestionRepository(session)
            earlier = [(item.question, item.answer or '') for item in await asked.earlier(stored, EARLIER)]
            finding_id = await asked.finding_of_issue(taken.question.issue_keys, taken.question.issue_url) if taken.question.issue_id else None
            conversation = AgentConversation(
                title                = plain(f'{taken.question.kind.capitalize()} · {stored.place_name}: {taken.question.text}'),
                agent_id             = provider.agent_id,
                provider_id          = str(provider.id),
                share_context        = False,
                sharing_confirmed_at = utc_now(),
                created_by_kind      = 'user',
            )
            session.add(conversation)
            await session.flush()
            stored.conversation_id = conversation.id
            await session.commit()
            provider_id, conversation_id = provider.id, conversation.id

        try:
            text, failure = await self.ask(conversation_id, provider_id, Asked(self, taken.question.kind, brief(taken.question, earlier, finding_id), taken.id))

        finally:
            await asyncio.shield(self.archive(conversation_id))

        if not text:
            return failure or 'The model gave no answer'

        return await self.deliver(taken, *outgoing(text))

    async def ask(self, conversation_id: int, provider_id: int, role: Asked) -> Tuple[Optional[str], Optional[str]]:
        """
        One turn of the model.

        Returns:
            What it wrote, and why it wrote nothing.
        """

        handle = self.providers.launch(conversation_id, provider_id, role)

        try:
            await asyncio.wait({handle.job}, timeout=ANSWER_SECONDS)

        finally:
            if not handle.job.done():
                handle.job.cancel()
                await asyncio.gather(handle.job, return_exceptions=True)

                if handle.task_id is not None:
                    await asyncio.shield(self.providers.deps().bridge.cancel_task(handle.task_id, 'timeout'))

                handle.failure = 'The model took too long'

        return handle.answer, handle.failure

    async def deliver(self, taken: Taken, text: str, finding_ids: List[int]) -> Optional[str]:
        """
        Send an answer, if the user still allows it there.

        Returns:
            Why it was not sent, None when it was.
        """

        if self.safety.halted:
            return 'emergency_stop'

        async with self.sessions() as session:
            row = await self.allowed(session, taken.question)

            if row is None:
                return NOT_ALLOWED

            named = await cards(session, finding_ids, row.link_base_url)

            stored = await session.get(IntegrationQuestion, taken.id)
            stored.answer, stored.finding_ids = text, [card.finding_id for card in named]
            await session.commit()

        await asyncio.shield(self.send_and_close(row, taken, text, named))

        return None

    async def send_and_close(self, row: Integration, taken: Taken, text: str, named: Sequence[Card]) -> None:
        """
        Send an answer that is stored already, and note that it went out.
        """

        try:
            await self.send(row, taken.question, text, named)

        except ProviderFailedError as error:
            if error.code == 'unavailable':
                raise UnknownDelivery(error.message, code=error.code) from error

            raise

        try:
            await self.close(taken, 'answered')

        except Exception:
            logger.exception('The answer to question %d was sent, but that could not be stored', taken.id)

    async def allowed(self, session: AsyncSession, question: Question) -> Optional[Integration]:
        """
        The connection, while it may speak where the question was asked.
        """

        row = await IntegrationRepository(session).of(question.kind)
        listening = row is not None and waits_for(row) is None and allows(row, question.place_id)

        return row if listening else None

    async def send(self, row: Integration, question: Question, text: str, named: Sequence[Card] = ()) -> None:
        """
        Write to where the question was asked.

        Raises:
            ProviderFailedError: The service did not take it.
        """

        secrets = secrets_of(row, self.settings)

        if question.kind == 'linear':
            written = {'issueId': question.issue_id, 'parentId': question.thread, 'body': linear.reply(text, named, not row.is_app)}
            made = linear.record((await LinearClient(self.endpoint('linear')).call(secrets['key'], linear.REPLY, input=written)).get('commentCreate'))

            if made.get('success') is not True:
                raise ProviderFailedError('Linear did not take the comment', code='bad_request')

            return

        message = slack.message(text, named)
        client = SlackClient(self.endpoint('slack'))

        if question.private:
            await client.call('chat.postEphemeral', secrets['bot'], channel=question.place_id, user=question.asker_id, **message)

        else:
            await client.call('chat.postMessage', secrets['bot'], channel=question.place_id, thread_ts=question.thread, **message)

    async def tell(self, question: Question, text: str) -> None:
        """
        A fixed sentence in place of an answer, where that is allowed. It
        is a courtesy: when it cannot be sent either, nothing follows.
        """

        async with self.sessions() as session:
            row = await self.allowed(session, question)

        if row is None:
            return

        try:
            await self.send(row, question, text)

        except ProviderFailedError:
            return

    async def close(self, taken: Taken, state: str, reason: Optional[str] = None) -> None:
        """
        Store how a question ended. One that was answered stays answered.
        """

        async with self.sessions() as session:
            row = await session.get(IntegrationQuestion, taken.id)

            if row is not None and row.state != 'answered':
                row.state = state
                row.reason = masked(reason)[:200] if reason else None
                row.answered_at = datetime.now(timezone.utc)
                await session.commit()

        await self.audit(taken, 'ok' if state == 'answered' else 'error', None if state == 'answered' else 'not_answered')
        await self.bus.emit(EVENT, {'kind': taken.question.kind})

    async def archive(self, conversation_id: int) -> None:
        """
        Close the conversation an answer was worked out in: it holds an
        outsider's text, so nobody goes on in it.
        """

        async with self.sessions() as session:
            conversation = await session.get(AgentConversation, conversation_id)

            if conversation is not None:
                conversation.archived_at = utc_now()
                await session.commit()

    async def audit(self, taken: Taken, outcome: str, code: Optional[str]) -> None:
        actor = Principal(PrincipalKind.AGENT, transport=taken.question.kind)

        async with self.sessions() as session:
            await AgentServices(session, self.bus, self.agents).audit.record(actor, 'integration_question', outcome, error_code=code, refs={'integration_question_id': taken.id})
