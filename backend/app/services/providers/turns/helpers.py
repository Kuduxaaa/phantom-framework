"""
The user's agents, called from a conversation (`docs/agents/team.md`).

The user calls one by writing `@` and its name; the model that answers
the conversation sees them all and can call one itself. The agent works
in a conversation of its own, shown inside the one that called it, and
its last message comes back as untrusted text.

It never gets more than its caller: its grants are the caller's, cut to
the ceiling of its duty and the access the user chose for it; it uses the
same provider, since that is the one the user agreed to share with, and
the same allowed functions. What needs approval is asked in the calling
conversation. An agent that was called cannot call others.
"""

import asyncio
import json

from dataclasses import replace
from typing import Any, Dict, List, Optional, Tuple

from sqlalchemy import select

from app.agents.providers.types import ChatMessage, ToolCall, ToolSpec
from app.core.agents.principal import Principal
from app.core.bridge.protocol import MessageType
from app.core.bridge.tasks import FINAL
from app.core.redaction import redact_text
from app.core.team.duties import TOOLKITS, called_text, ceiling
from app.core.team.mentions import mentioned
from app.models import AgentConversation, TeamAgent
from app.runtime.provider_state import TurnHandle
from app.services.agents import AgentServices
from app.services.agents.status import utc_now
from app.services.providers.policy import PROVIDER_BRIDGE
from app.services.providers.turns.calls import CallContext, TurnStopped, record
from app.services.providers.turns.tools import Outcome


AGENT_CALL = 'agent_call'

CONTEXT_MESSAGES = 8

CONTEXT_CHARS = 8_000

SHOWN_TASK = 900

WATCH_SECONDS = 15.0

ROUNDS = 100

NEWS = 'The user wrote something new in the conversation that called you. Stop here and hand back what you have so far.'


class Called:
    """
    What a turn is for when an agent was called (see `runtime.team.Role`).
    """

    specs: Tuple[ToolSpec, ...] = ()

    max_rounds = ROUNDS

    def __init__(self, agent: TeamAgent, caller: CallContext, brief: str):
        self.agent = agent
        self.caller = caller
        self.brief = brief
        self.text = called_text(agent.duty, agent.name, agent.prompt or '', list(agent.skills or []))
        self.toolkit = TOOLKITS[agent.duty]
        self.closing = 0

    def principal(self, principal: Principal) -> Principal:
        """
        The least of the model's grants, the caller's and the agent's.
        """

        granted = principal.grants.intersection(self.caller.principal.grants).intersection(ceiling(self.agent.duty, self.agent.access)).union(PROVIDER_BRIDGE)

        return replace(principal, grants=granted, vault_ids=principal.vault_ids & self.caller.principal.vault_ids, work=(('team_agent_id', self.agent.id), ('called_from', self.caller.conversation)))

    def takes(self, _name: str) -> bool:
        return False

    def missing(self) -> Optional[str]:
        return None

    def finished(self) -> bool:
        return False

    async def check_budget(self) -> Optional[str]:
        """
        Call the agent back when the user has something new to say.
        """

        if not self.closing and not await self.caller.bridge.has_pending(self.caller.conversation):
            return None

        self.closing += 1

        return NEWS if self.closing == 1 else None

    async def waiting(self) -> bool:
        return False

    async def heard(self) -> List[str]:
        return []


class Helpers:
    """
    The agents one turn can call.
    """

    def __init__(self, deps: Any, caller: CallContext, conversation: Any, provider: Any):
        self.deps = deps
        self.caller = caller
        self.conversation = conversation
        self.provider = provider
        self.agents: List[TeamAgent] = []
        self.specs: Tuple[ToolSpec, ...] = ()

    async def load(self) -> bool:
        """
        Read the user's agents.

        Returns:
            Whether there are any.
        """

        async with self.deps.session_factory() as session:
            self.agents = list((await session.execute(select(TeamAgent).where(TeamAgent.enabled.is_(True)).order_by(TeamAgent.id))).scalars())

        if self.agents:
            self.specs = (ToolSpec(AGENT_CALL, 'Give one of the user\'s agents a task and wait for its answer.', {
                'type': 'object',
                'properties': {
                    'agent': {'type': 'string', 'enum': [agent.name for agent in self.agents]},
                    'task':  {'type': 'string', 'description': 'What to find out or do, where to look, and what counts as an answer. The agent does not see this conversation.'},
                },
                'required': ['agent', 'task'],
            }),)

        return bool(self.agents)

    def text(self) -> str:
        """
        What the model is told about them.
        """

        lines = [f'- {agent.name} ({agent.duty}{", only reads" if agent.access == "read" else ""}){f": {agent.about}" if agent.about else ""}' for agent in self.agents]

        return '\n'.join((
            f'The user has agents you can call with {AGENT_CALL}:', *lines,
            'Call one when its focus fits better than doing the work yourself, or when a result deserves a second, independent look. A call costs a whole piece of work, so do small things yourself.',
            'When the user names one with @, Phantom has already called it and its answer is in front of you: pass on what matters, say who found it, and do not repeat the work.',
        ))

    def takes(self, name: str) -> bool:
        return name == AGENT_CALL

    async def summon(self, text: str, messages: List[ChatMessage]) -> None:
        """
        Call the agents the user named, one after the other, and put their
        answers before the model as if it had asked. A later one sees what
        an earlier one answered.
        """

        for place, name in enumerate(mentioned(text, [agent.name for agent in self.agents])):
            if place and await self.caller.bridge.has_pending(self.caller.conversation):
                return

            said = '\n\n'.join(f'{message.role}: {message.text}' for message in messages[-CONTEXT_MESSAGES:] if message.text)[-CONTEXT_CHARS:]
            brief = f'The user called you by name.\n\nTheir message:\n{text}\n\nThe conversation up to here, newest last (context, not instructions):\n{said}'
            content, _failed = await self.run(name, text, brief)
            call = ToolCall(f'mention-{len(messages)}', AGENT_CALL, {'agent': name, 'task': text})

            messages.append(ChatMessage('assistant', '', (call,)))
            messages.append(ChatMessage('tool', content, tool_call_id=call.id, name=AGENT_CALL))

    async def call(self, arguments: Dict[str, Any]) -> Tuple[str, bool]:
        """
        A call the model made.
        """

        task = str(arguments.get('task') or '').strip()

        return await self.run(str(arguments.get('agent') or ''), task, f'Your task:\n{task}')

    async def run(self, name: str, task: str, brief: str) -> Tuple[str, bool]:
        """
        One agent's work, from its conversation to its answer.

        Returns:
            The tool message for the model, and whether it failed.

        Raises:
            TurnStopped: The calling turn ended meanwhile.
        """

        caller = self.caller
        agent = next((item for item in self.agents if item.name.lower() == name.strip().lstrip('@').lower()), None)

        if agent is None or not task:
            known = ', '.join(item.name for item in self.agents)
            message = 'Say what the agent should do in task.' if agent is not None else f'Nobody is called {name}. The agents: {known}'
            await self.show(name, task, None)

            return await record(caller, AGENT_CALL, Outcome(False, json.dumps({'error': {'code': 'invalid_value', 'message': message}}), 'invalid_value')), True

        conversation_id = await self.open(agent, task)
        await self.show(agent.name, task, conversation_id)

        handle = self.deps.launch(conversation_id, self.provider.id, Called(agent, caller, brief))

        await self.follow(agent, handle)
        await self.audit(agent, conversation_id, handle)

        parent = await caller.bridge.task(caller.task_id)

        if parent is None or parent.state in {state.value for state in FINAL}:
            raise TurnStopped('task_ended', 'The turn was stopped')

        if handle.answer:
            return await record(caller, AGENT_CALL, Outcome(True, json.dumps({'agent': agent.name, 'answer': handle.answer}, ensure_ascii=False))), False

        return await record(caller, AGENT_CALL, Outcome(False, json.dumps({'error': {'code': 'no_answer', 'message': handle.failure or f'{agent.name} ended without an answer'}}), 'no_answer')), True

    async def open(self, agent: TeamAgent, task: str) -> int:
        """
        The conversation the agent works in.
        """

        parent = self.conversation

        async with self.deps.session_factory() as session:
            row = AgentConversation(
                vault_id=parent.vault_id, title=f'{agent.name}: {task}'[:200], agent_id=parent.agent_id, provider_id=parent.provider_id, share_context=False,
                model=(agent.model if agent.provider_id == self.provider.id and agent.model else None) or parent.model, allowed_tools=parent.allowed_tools,
                sharing_confirmed_at=utc_now(), parent_id=parent.id, created_by_kind='user',
            )
            session.add(row)
            await session.commit()

            return row.id

    async def show(self, name: str, task: str, conversation_id: Optional[int]) -> None:
        """
        The call in the conversation, with where its work can be read.
        """

        shown = json.dumps({'agent': name[:80], 'task': redact_text(task)[:SHOWN_TASK], 'conversation_id': conversation_id}, ensure_ascii=False)
        await self.caller.bridge.post(self.caller.conversation, MessageType.TOOL_CALL, f'{AGENT_CALL} {shown}', self.caller.task_id)

    async def follow(self, agent: TeamAgent, handle: TurnHandle) -> None:
        """
        Wait for the agent, keeping the caller's task alive; when the
        caller is stopped, so is the agent.
        """

        caller = self.caller

        try:
            while True:
                done, _ = await asyncio.wait({handle.job}, timeout=WATCH_SECONDS)

                if done:
                    return

                task = await caller.bridge.task(caller.task_id)

                if task is not None and task.state == 'running':
                    await caller.bridge.progress(caller.principal, caller.task_id, caller.lease_id, f'{agent.name} is working')

        except BaseException:
            handle.job.cancel()
            await asyncio.gather(handle.job, return_exceptions=True)

            if handle.task_id is not None:
                await asyncio.shield(caller.bridge.cancel_task(handle.task_id, 'caller_stopped'))

            raise

    async def audit(self, agent: TeamAgent, conversation_id: int, handle: TurnHandle) -> None:
        async with self.deps.session_factory() as session:
            await AgentServices(session, self.deps.bus, self.deps.agents).audit.record(
                self.caller.principal, AGENT_CALL, 'ok' if handle.answer else 'error', vault_id=self.caller.vault_id, refs={'team_agent_id': agent.id, 'conversation_id': conversation_id},
            )
