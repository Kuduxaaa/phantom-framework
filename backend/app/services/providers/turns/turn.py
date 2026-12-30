"""
One provider turn (`docs/agents/model-providers.md`): the user's queued
messages in a provider conversation are answered.

1. The messages are taken (delivered). Nothing is sent unless the
   provider is enabled and the user confirmed what the conversation
   shares; otherwise the messages fail with the reason.
2. A Bridge task tracks the turn (`reply`, sensitive: never resumed
   silently after a restart); Stop cancels it and the stream at once.
3. Each round checks the token budgets, streams the answer, records the
   usage and runs the function calls. Long work is normal, so
   `MAX_ROUNDS` is only a backstop; a model that asks for exactly the
   same calls `MAX_REPEATS` rounds in a row is stuck and stops sooner.
4. A message the user sends while the turn runs is taken before the
   next round, so it can redirect the work: calls of the round that have
   not run yet are skipped, and an answer that was just finished is
   followed by another round.
5. An agent the user names with `@` works first, in a conversation of
   its own (`helpers`), and the model answers with what it found; the
   model can call one itself.
6. A turn never ends in silence: a model that finishes without any text
   is asked for its answer, and the user is told when none comes.
7. A failure ends the turn with an error message naming the code; the
   task fails with it.
"""

import asyncio

from dataclasses import dataclass
from typing import Any, Callable, List, Optional, Tuple

from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.agents.providers.types import ChatMessage, ChatRequest, ToolSpec
from app.core.agents.permissions import GrantSet
from app.core.agents.presets import matching_preset
from app.core.bridge.plan import PLAN_DESCRIPTION, PLAN_FUNCTION, PLAN_SCHEMA
from app.core.bridge.protocol import Delivery, MessageType
from app.core.clock import utc_now
from app.core.events import Event, EventBus
from app.core.exceptions import InvalidStateError
from app.models import AgentMessage
from app.repositories import AgentTokenRepository, AiProviderRepository, ConversationRepository
from app.runtime.agents import AgentRuntime
from app.runtime.provider_state import ProviderState, TurnHandle
from app.services.agents.status import token_status
from app.services.providers.access import PROVIDER_EVENT
from app.services.providers.turns.bridge_ops import TurnBridge
from app.services.providers.turns.calls import CallContext, TurnStopped, offered_map, run_call
from app.services.providers.turns.framing import Framed, framed, provider_principal, user_text
from app.services.providers.turns.helpers import Helpers
from app.services.providers.turns.question import QUESTION_SPEC
from app.services.providers.turns.rounds import RoundStream, run_round
from app.services.providers.usage_service import UsageService


MAX_ROUNDS = 100

MAX_REPEATS = 5

MAX_FAILURES = 8

MAX_STALLED_ROUNDS = 4

SOFT_WRAPUP_ROUNDS = 12

HARD_WRAPUP_ROUNDS = 30

WRAPUP_NOTE = (
    '\n\nYou have already made many function calls this turn. Unless another call is truly necessary to '
    'answer the user, stop now and write your answer from what you already have, citing the evidence you gathered.'
)

HARD_WRAPUP_NOTE = (
    '\n\nYou have spent a large number of rounds on this turn. Do not open any new line of investigation. '
    'If the work the user asked for is done — for example every step of your plan is complete — stop calling '
    'functions and write your final answer now from the evidence you have. Make a call only if it is strictly '
    'required to answer the question in front of you.'
)

MAX_EMPTY_ANSWERS = 2


def standing(token: Any, conversation: Any, role: Any) -> List[str]:
    """
    The calls the user allowed for good, which run in a conversation that
    asks first.

    A model given everything runs without asking by default, so its user
    chose to be asked in this conversation, and nothing is exempt. A
    scan's work keeps the exemptions: nobody made that choice there.
    """

    kept = list(token.auto_approve or [])
    chosen = role is None and conversation.scan_id is None

    if chosen and not conversation.bypass_approvals and matching_preset(GrantSet.parse(token.grants or {})) == 'full_access':
        return []

    return kept


def wrapup_note(elapsed: int) -> str:
    """
    The wrap-up guidance appended to the system framing for a round, given
    how many rounds have run since the user last steered. Nothing early on,
    a gentle reminder once calls pile up, and a firm one after many rounds,
    so a turn that has met its goal is pressed to stop and answer rather
    than open new work. The guidance never ends the turn by itself.
    """

    if elapsed >= HARD_WRAPUP_ROUNDS:
        return HARD_WRAPUP_NOTE

    if elapsed >= SOFT_WRAPUP_ROUNDS:
        return WRAPUP_NOTE

    return ''

ASK_FOR_ANSWER = (
    'Your last reply had no text, so the user sees nothing. Answer their message now in plain text: what you did, '
    'what you found, and the evidence for it. Say what you could not confirm.'
)

NO_ANSWER = 'The model finished without an answer, also when asked again. What it did is above; send "continue" to ask once more, or pick another model.'

SKIPPED_CALL = 'Not run: the user sent a new message meanwhile. Read it, then decide whether this call is still needed.'

FAILURE_TEXT = {
    'auth':             'The provider refused the credential. Check it in Settings → Connections → AI providers.',
    'rate_limit':       'The provider is rate limiting requests. Try again shortly.',
    'unavailable':      'The provider could not be reached or is down.',
    'invalid_model':    'The provider does not know this model. Pick another one.',
    'context_exceeded': 'The conversation no longer fits the model context. Start a new conversation.',
    'interrupted':      'The answer was interrupted.',
    'bad_request':      'The provider refused the request.',
}


CONNECTION_FAILURES = frozenset({'auth', 'unavailable', 'invalid_model'})

MAX_TOOL_RESULT_CHARS = 12_000

CHARS_PER_TOKEN = 3

CONTEXT_RESERVE_CHARS = 16_000

MIN_CONTEXT_CHARS = 24_000


def clamp_result(text: str) -> str:
    """
    A tool result the model sees, shortened so one large answer (a whole
    page, a long list) cannot by itself fill the context window; the full
    result is still recorded for the user.
    """

    if len(text) <= MAX_TOOL_RESULT_CHARS:
        return text

    head = MAX_TOOL_RESULT_CHARS - 120

    return text[:head] + f'\n\n[... {len(text) - head} more characters not shown to the model ...]'


def context_budget(context_limit: Optional[int], max_output_tokens: int) -> int:
    """
    How many characters of messages to send, from the model's context
    window, leaving room for the system framing, the tools and the answer.
    """

    window = (context_limit or 8_000) * CHARS_PER_TOKEN
    reserve = CONTEXT_RESERVE_CHARS + max_output_tokens * CHARS_PER_TOKEN

    return max(window - reserve, MIN_CONTEXT_CHARS)


def fit_context(messages: List[ChatMessage], base: int, budget: int) -> Tuple[ChatMessage, ...]:
    """
    Keep the framed prefix and as many of the most recent tool-calling
    rounds as fit the budget, dropping whole oldest rounds so a tool
    result is never orphaned from the call it answers. What the user said
    while the turn was running is never dropped.
    """

    prefix, extra = messages[:base], messages[base:]
    groups: List[List[ChatMessage]] = []

    for message in extra:
        if message.role in ('assistant', 'user') or not groups:
            groups.append([message])
        else:
            groups[-1].append(message)

    def size(items: List[ChatMessage]) -> int:
        return sum(len(item.text or '') for item in items)

    total = size(prefix) + sum(size(group) for group in groups)

    index = 0

    while index < len(groups) - 1 and total > budget:
        if groups[index][0].role == 'user':
            index += 1
        else:
            total -= size(groups.pop(index))

    return tuple(prefix) + tuple(message for group in groups for message in group)


@dataclass
class TurnDeps:
    """
    What a turn uses.
    """

    session_factory: async_sessionmaker[AsyncSession]
    bus:             EventBus
    agents:          AgentRuntime
    state:           ProviderState
    bridge:          TurnBridge
    launch:          Optional[Callable] = None


PLAN_SPEC = ToolSpec(PLAN_FUNCTION, PLAN_DESCRIPTION, PLAN_SCHEMA)

class Turn:
    """
    Runs one turn of one conversation.
    """

    def __init__(self, deps: TurnDeps, handle: TurnHandle):
        self.deps = deps
        self.handle = handle
        self.bridge = deps.bridge
        self.task: Optional[tuple] = None
        self.principal = None
        self.stream: Optional[RoundStream] = None
        self.helpers: Optional[Helpers] = None
        self.wanted: List[str] = []

    def usage(self, session: AsyncSession) -> UsageService:
        """
        The usage service of a unit of work.
        """

        return UsageService(session, self.deps.bus, self.deps.agents, self.deps.state)

    async def run(self) -> None:
        """
        Take the pending messages and answer them.
        """

        conversation_id = self.handle.conversation_id
        pending = await self.bridge.take_pending(conversation_id)

        role = self.handle.role

        if not pending and role is None:
            return

        async with self.deps.session_factory() as session:
            conversation = await ConversationRepository(session).get(conversation_id)
            provider = await AiProviderRepository(session).get(self.handle.provider_id)
            token = await AgentTokenRepository(session).get(provider.token_id) if provider is not None and provider.token_id else None
            adapter = await self.usage(session).adapter(provider) if provider is not None else None

        refusal = self.refusal(conversation, provider, token)

        if refusal is not None:
            await self.refuse(pending, *refusal)

            return

        self.principal = provider_principal(provider, token)

        if role is not None:
            self.principal = role.principal(self.principal)

        self.wanted = [message.content or '' for message in pending]
        refs = [ref for message in pending for ref in (message.refs or [])]
        task_id, lease_id = await self.bridge.start_task(self.principal, conversation.id, refs)
        self.task = (task_id, lease_id)
        self.handle.task_id = task_id

        try:
            await self.answer(conversation, provider, token, adapter, task_id, lease_id)

        except TurnStopped as stopped:
            self.handle.failure = stopped.message
            await self.bridge.post(conversation.id, MessageType.ERROR, stopped.message, task_id)

        except asyncio.CancelledError:
            if self.stream is not None:
                await asyncio.shield(self.stream.close())

            raise

    async def steer(self, messages: List[ChatMessage]) -> bool:
        """
        Add what the user sent since the turn started.

        Returns:
            Whether there was anything.
        """

        pending = await self.bridge.take_pending(self.handle.conversation_id)
        messages.extend(ChatMessage('user', user_text(message, self.principal)[0]) for message in pending)

        if self.helpers is not None and pending:
            await self.helpers.summon('\n\n'.join(message.content or '' for message in pending), messages)

        heard = [] if self.handle.role is None else await self.handle.role.heard()
        messages.extend(ChatMessage('user', text) for text in heard)

        return bool(pending or heard)

    def refusal(self, conversation: Any, provider: Any, token: Any) -> Optional[tuple]:
        """
        Why the turn may not start, if it may not.
        """

        if conversation is None or conversation.archived_at is not None:
            return ('conversation_closed', 'The conversation is archived.')

        if provider is None or not provider.enabled or token is None or token_status(token, utc_now()) != 'active':
            return ('provider_unavailable', 'This provider is disabled or removed.')

        if conversation.sharing_confirmed_at is None:
            return ('sharing_not_confirmed', 'Confirm what this conversation shares with the provider before sending.')

        if not provider.model and not conversation.model:
            return ('no_model', 'Choose a model for this provider first.')

        return None

    async def refuse(self, pending: List[AgentMessage], code: str, text: str) -> None:
        """
        Fail the messages and say why.
        """

        self.handle.failure = text
        await self.bridge.fail_messages(pending, code)
        await self.bridge.post(self.handle.conversation_id, MessageType.ERROR, text)

    async def answer(self, conversation, provider, token, adapter, task_id: int, lease_id: str) -> None:
        """
        The rounds of the turn.
        """

        rows = [row for row in await self.bridge.history(conversation.id) if row.sender_kind != 'user' or row.delivery != Delivery.QUEUED.value]
        context, notice = (None, '')

        if conversation.share_context:
            context, notice = await self.bridge.context(self.principal, conversation.id)

        role = self.handle.role
        shaped = framed(rows if role is None else [], self.principal, context, notice, bool(conversation.bypass_approvals))

        if role is not None:
            shaped = Framed(f'{shaped.system}\n\n{role.text}', (ChatMessage('user', role.brief),))

        tools = self.deps.state.tools
        capabilities = await tools.allowed(self.principal, conversation.allowed_tools) if tools is not None and adapter.capabilities.function_calling else []
        messages: List[ChatMessage] = list(shaped.messages)

        if role is not None:
            capabilities = [item for item in capabilities if item.name in role.toolkit]

        model = conversation.model or provider.model

        calls = CallContext(
            bridge       = self.bridge,
            tools        = tools,
            principal    = self.principal,
            handle       = self.handle,
            conversation = conversation.id,
            task_id      = task_id,
            lease_id     = lease_id,
            provider     = provider.display_name,
            auto_approve = standing(token, conversation, role),
            offered      = offered_map(capabilities),
            role         = role,
        )

        if role is not None:
            role.turn = calls

        base = len(shaped.messages)

        if role is None and self.deps.launch is not None and adapter.capabilities.function_calling:
            helpers = Helpers(self.deps, calls, conversation, provider)

            if await helpers.load():
                self.helpers = calls.helpers = helpers
                shaped = Framed(f'{shaped.system}\n\n{helpers.text()}', shaped.messages, shaped.withheld)
                await helpers.summon('\n\n'.join(self.wanted), messages)

        previous: Optional[List[tuple]] = None
        repeats = 0
        failures = 0
        stalled = 0
        directed = 0
        budget = context_budget(provider.context_limit, provider.max_output_tokens or 2048)

        rounds = MAX_ROUNDS if role is None else role.max_rounds
        nudged = False
        empty = 0

        for round_number in range(rounds):
            if round_number and await self.steer(messages):
                previous, repeats, failures, stalled, directed = None, 0, 0, 0, round_number

            try:
                async with self.deps.session_factory() as session:
                    await self.usage(session).check_budget(provider, conversation, provider.max_output_tokens or 2048)

                if role is not None:
                    warning = await role.check_budget()

                    if warning is not None:
                        messages.append(ChatMessage('user', warning))

            except InvalidStateError as error:
                self.handle.failure = error.message
                await self.bridge.post(conversation.id, MessageType.ERROR, error.message, task_id)
                await self.bridge.fail(self.principal, task_id, lease_id, 'budget_exceeded', error.message)

                return

            usable = [] if role is not None and role.closing else capabilities
            specs = tuple(item.spec for item in usable) + ((PLAN_SPEC, *(() if conversation.bypass_approvals else (QUESTION_SPEC,))) if adapter.capabilities.function_calling and role is None else ()) + (() if role is None else role.specs) + (() if self.helpers is None else self.helpers.specs)
            system = shaped.system + wrapup_note(round_number - directed)
            request = ChatRequest(model, system, fit_context(messages, base, budget), specs, provider.max_output_tokens or 2048)
            self.stream = RoundStream(self.bridge, conversation.id, task_id)
            got = await run_round(adapter, request, self.stream)
            self.stream = None

            if round_number == 0 or got.error is not None:
                await self.reached(provider.id, got.error)

            if got.input_tokens or got.output_tokens:
                async with self.deps.session_factory() as session:
                    await self.usage(session).record(provider, conversation, model, got.input_tokens, got.output_tokens)

            if got.error is not None:
                text = FAILURE_TEXT.get(got.error.code, 'The provider failed.')
                self.handle.failure = text
                detail = text if got.error.code == 'context_exceeded' else f'{text}\n\n{got.error.code}: {got.error.message}' + (f' (retry after {int(got.error.retry_after)} s)' if got.error.retry_after else '')

                await self.bridge.post(conversation.id, MessageType.ERROR, detail, task_id)
                await self.bridge.fail(self.principal, task_id, lease_id, got.error.code, got.error.message)

                return

            if not got.calls and round_number + 1 < rounds and (await self.bridge.has_pending(conversation.id) or (role is not None and await role.waiting())):
                messages.append(ChatMessage('assistant', got.text))

                continue

            if not got.calls and role is not None and not nudged and role.missing() is not None:
                nudged = True
                messages.extend((ChatMessage('assistant', got.text or '…'), ChatMessage('user', role.missing())))

                continue

            if not got.calls and role is None and not (got.text or '').strip():
                empty += 1

                if empty > MAX_EMPTY_ANSWERS or round_number + 1 >= rounds:
                    await self.pause(conversation.id, task_id, lease_id, NO_ANSWER)

                    return

                messages.extend((ChatMessage('assistant', '…'), ChatMessage('user', ASK_FOR_ANSWER)))

                continue

            if not got.calls:
                self.handle.answer = got.text or ''
                await self.bridge.complete(self.principal, task_id, lease_id, None)

                return

            asked = [(call.name, call.arguments) for call in got.calls]
            repeats = repeats + 1 if asked == previous else 1
            previous = asked

            if repeats >= MAX_REPEATS:
                await self.pause(conversation.id, task_id, lease_id, f'Stopped: the model asked for the same call {MAX_REPEATS} times in a row.')

                return

            messages.append(ChatMessage('assistant', got.text, tuple(got.calls)))

            round_failed = False

            for call in got.calls:
                if await self.bridge.has_pending(conversation.id):
                    messages.append(ChatMessage('tool', SKIPPED_CALL, tool_call_id=call.id, name=call.name))

                    continue

                content, failed = await run_call(calls, call)
                messages.append(ChatMessage('tool', clamp_result(content), tool_call_id=call.id, name=call.name))
                failures = failures + 1 if failed else 0
                round_failed = round_failed or failed

                if failures >= MAX_FAILURES:
                    await self.pause(conversation.id, task_id, lease_id, f'Stopped: {MAX_FAILURES} function calls in a row failed. Check the provider and the model, then send "continue" to retry.')

                    return

            if role is not None and role.finished():
                self.handle.answer = got.text or ''
                await self.bridge.complete(self.principal, task_id, lease_id, None)

                return

            stalled = stalled + 1 if round_failed and not (got.text or '').strip() else 0

            if stalled >= MAX_STALLED_ROUNDS:
                await self.pause(conversation.id, task_id, lease_id, f'Stopped: {MAX_STALLED_ROUNDS} rounds of function calls in a row failed without the model saying anything. It looks stuck; review the task and send "continue" to resume.')

                return

            await self.bridge.progress(self.principal, task_id, lease_id, f'Round {round_number + 2}')

        await self.pause(conversation.id, task_id, lease_id, f'Paused after {rounds} rounds of function calls. Send "continue" to go on.')

    async def reached(self, provider_id: int, error: Any) -> None:
        """
        Keep the provider's status true to what just happened: an answer
        proves the connection works, a refused or unreachable one that it
        does not. Other failures say nothing about the connection.
        """

        if error is not None and error.code not in CONNECTION_FAILURES:
            return

        async with self.deps.session_factory() as session:
            providers = AiProviderRepository(session)
            provider = await providers.get(provider_id)

            if provider is None:
                return

            changed = provider.last_test_ok is not (error is None)

            await providers.update(provider, {
                'last_test_at':    utc_now(),
                'last_test_ok':    error is None,
                'last_test_code':  None if error is None else error.code,
                'last_test_error': None if error is None else error.message,
            })

            await session.commit()

        if changed:
            await self.deps.bus.publish(Event(PROVIDER_EVENT, {'id': provider_id, 'action': 'tested'}))

    async def pause(self, conversation_id: int, task_id: int, lease_id: str, text: str) -> None:
        """
        End the turn early and say why; the conversation stays open.
        """

        self.handle.failure = text

        await self.bridge.post(conversation_id, MessageType.ERROR, text, task_id)
        await self.bridge.complete(self.principal, task_id, lease_id, text)
