"""
The Bridge operations of a provider turn, each in its own unit of work
through the Phase B services, so the interface sees every step exactly
as it would for any agent: the turn's task (created, claimed, running,
awaiting approval, completed or failed), the streamed answer (deltas,
then finalize), tool call and result messages, and approvals.
"""

from contextlib import asynccontextmanager
from typing import Any, AsyncIterator, List, Optional, Tuple

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.core.agents.principal import Principal
from app.core.bridge.protocol import Delivery, EventType, MessageType
from app.core.bridge.refs import Ref
from app.core.events import EventBus
from app.core.exceptions import ScopeViolationError
from app.models import AgentApproval, AgentMessage, AgentTask, Workspace
from app.runtime.agents import AgentRuntime
from app.runtime.bridge_state import BridgeState
from app.schemas.bridge import ApprovalCreate, TaskCreate, TaskError
from app.services.agents.status import utc_now
from app.services.bridge import BridgeServices


LEASE_SECONDS = 3600

TURN_TYPES = ('text', 'attachment')


class TurnBridge:
    """
    Bridge access of the provider runtime.
    """

    def __init__(self, session_factory: async_sessionmaker[AsyncSession], bus: EventBus, agents: AgentRuntime, state: BridgeState):
        self.session_factory = session_factory
        self.bus = bus
        self.agents = agents
        self.state = state

    @asynccontextmanager
    async def services(self) -> AsyncIterator[BridgeServices]:
        """
        Bridge services of a fresh unit of work.
        """

        async with self.session_factory() as session:
            yield BridgeServices(session, self.bus, self.agents, self.state)

    async def take_pending(self, conversation_id: int) -> List[AgentMessage]:
        """
        The user's queued messages of a conversation, now delivered;
        only text and attachments are returned (approval decisions the
        user posts are delivered without starting a turn).
        """

        async with self.services() as bridge:
            conversation = await bridge.messages.conversations.get(conversation_id)
            query = (
                select(AgentMessage)
                .where(AgentMessage.conversation_id == conversation_id, AgentMessage.sender_kind == 'user', AgentMessage.delivery == Delivery.QUEUED.value)
                .order_by(AgentMessage.seq)
            )
            rows = list((await bridge.messages.session.execute(query)).scalars().all())

            if rows and conversation is not None:
                await bridge.messages.deliver(conversation, rows)

            return [row for row in rows if row.type in TURN_TYPES]

    async def has_pending(self, conversation_id: int) -> bool:
        """
        Whether the user sent something a running turn has not read yet.
        """

        async with self.services() as bridge:
            query = (
                select(AgentMessage.id)
                .where(
                    AgentMessage.conversation_id == conversation_id,
                    AgentMessage.sender_kind == 'user',
                    AgentMessage.delivery == Delivery.QUEUED.value,
                    AgentMessage.type.in_(TURN_TYPES),
                )
                .limit(1)
            )

            return (await bridge.messages.session.execute(query)).scalar_one_or_none() is not None

    async def bypasses(self, conversation_id: int) -> bool:
        """
        Whether the user lets the conversation run without asking, read
        fresh so switching it takes effect on the next call.
        """

        async with self.services() as bridge:
            conversation = await bridge.messages.conversations.get(conversation_id)

            return conversation is not None and bool(conversation.bypass_approvals)

    async def always_allows(self, conversation_id: int, operation: str) -> bool:
        """
        Whether the user allowed every call of one operation in the
        conversation, read fresh like `bypasses`.
        """

        async with self.services() as bridge:
            return bool(await bridge.approvals.approvals.standing(conversation_id, operation))

    async def out_of_scope(self, address: str) -> Optional[str]:
        """
        What the scope says against an address, None when it is allowed.
        """

        async with self.session_factory() as session:
            workspace = (await session.execute(select(Workspace).limit(1))).scalar_one_or_none()

            if workspace is None or workspace.scope.allows(address):
                return None

            return ScopeViolationError(workspace.scope.refused_name(address), workspace.name).message

    async def fail_messages(self, rows: List[AgentMessage], reason: str) -> None:
        """
        Fail user messages a turn could not take.
        """

        async with self.services() as bridge:
            messages = bridge.messages
            conversation = await messages.conversations.get(rows[0].conversation_id) if rows else None

            for row in rows:
                stored = await messages.messages.get(row.id)

                if stored is not None and conversation is not None:
                    await messages.messages.update(stored, {'delivery': Delivery.FAILED.value, 'failed_reason': reason[:64], 'failed_at': utc_now()})
                    await messages.record(EventType.MESSAGE_FAILED, stored, conversation, reason=reason)

            await messages.commit_and_publish()

    async def history(self, conversation_id: int, limit: int = 120) -> List[AgentMessage]:
        """
        The latest text messages of a conversation, oldest first. Function
        calls and their results are left out, so a long run of work does not
        push what was said out of reach. When the oldest one is not the
        user's, the user message before it is added in front.
        """

        said = (AgentMessage.conversation_id == conversation_id, AgentMessage.type == 'text')

        async with self.services() as bridge:
            session = bridge.messages.session
            query = select(AgentMessage).where(*said).order_by(AgentMessage.seq.desc()).limit(limit)
            rows = list(reversed((await session.execute(query)).scalars().all()))

            if rows and rows[0].sender_kind != 'user':
                query = select(AgentMessage).where(*said, AgentMessage.sender_kind == 'user', AgentMessage.seq < rows[0].seq).order_by(AgentMessage.seq.desc()).limit(1)
                rows = list((await session.execute(query)).scalars().all()) + rows

        return rows

    async def context(self, principal: Principal, conversation_id: int) -> Tuple[Optional[dict], str]:
        """
        The provider principal's redacted context view and its notice.
        """

        async with self.services() as bridge:
            view = await bridge.context.view(principal, conversation_id=conversation_id)

        return view.context, view.notice

    async def start_task(self, principal: Principal, conversation_id: int, refs: List[dict]) -> Tuple[int, str]:
        """
        Create, claim and start the turn's task.

        Returns:
            (task id, lease id).
        """

        async with self.services() as bridge:
            task = await bridge.tasks.create(principal, TaskCreate(
                conversation_id = conversation_id,
                action          = 'reply',
                context_refs    = [Ref(**ref) for ref in refs][:50],
                max_attempts    = 1,
                sensitive       = True,
            ))

        async with self.services() as bridge:
            claimed = await bridge.work.claim(principal, task.id, LEASE_SECONDS)

        async with self.services() as bridge:
            await bridge.work.progress(principal, task.id, claimed.lease_id, text='Thinking', lease_seconds=LEASE_SECONDS)

        return task.id, claimed.lease_id

    async def progress(self, principal: Principal, task_id: int, lease_id: str, text: str, plan: Optional[list] = None) -> None:
        """
        Report progress and renew the lease.
        """

        async with self.services() as bridge:
            await bridge.work.progress(principal, task_id, lease_id, text=text[:200], lease_seconds=LEASE_SECONDS, plan=plan)

    async def task(self, task_id: int) -> Optional[AgentTask]:
        """
        The task as stored now.
        """

        async with self.services() as bridge:
            return await bridge.tasks.tasks.get(task_id)

    async def complete(self, principal: Principal, task_id: int, lease_id: str, text: Optional[str]) -> None:
        """
        Complete the task.
        """

        async with self.services() as bridge:
            await bridge.work.complete(principal, task_id, lease_id, result_text=(text or '')[:500] or None)

    async def fail(self, principal: Principal, task_id: int, lease_id: str, code: str, message: str) -> None:
        """
        Fail the task with a code.
        """

        async with self.services() as bridge:
            await bridge.work.fail(principal, task_id, lease_id, TaskError(code=code[:48], message=message[:500]))

    async def open_stream(self, conversation_id: int, task_id: Optional[int], type: MessageType = MessageType.TEXT) -> int:
        """
        Open a streamed message (the answer, or the reasoning before it).
        """

        async with self.services() as bridge:
            return (await bridge.streams.begin_provider(conversation_id, type, task_id)).id

    async def append(self, message_id: int, text: str) -> None:
        """
        Stream a piece of the answer.
        """

        async with self.services() as bridge:
            message = await bridge.streams.messages.get(message_id)
            conversation = await bridge.streams.conversations.get(message.conversation_id)

            await bridge.streams.append_to(message, conversation, text)

    async def finalize(self, message_id: int) -> None:
        """
        Store the streamed answer.
        """

        async with self.services() as bridge:
            message = await bridge.streams.messages.get(message_id)
            conversation = await bridge.streams.conversations.get(message.conversation_id)

            if message.streaming:
                await bridge.streams.finalize_message(message, conversation)

    async def post(self, conversation_id: int, type: MessageType, content: str, task_id: Optional[int] = None, refs: Optional[list] = None) -> int:
        """
        Post a complete provider message.
        """

        async with self.services() as bridge:
            return (await bridge.streams.post_provider(conversation_id, type, content, task_id, refs)).id

    async def ask(self, principal: Principal, task_id: int, lease_id: str, operation: str, grant: str, reason: str, refs: List[dict], expires_in: Optional[int] = None) -> int:
        """
        Ask the user to approve a call; the task waits, `expires_in`
        seconds when that is set.
        """

        async with self.services() as bridge:
            approval = await bridge.approvals.request(principal, ApprovalCreate(
                task_id    = task_id,
                lease_id   = lease_id,
                operation  = operation,
                grant      = grant,
                reason     = reason,
                resources  = [Ref(**ref) for ref in refs][:20],
                expires_in = expires_in,
            ))

        return approval.id

    async def approval(self, approval_id: int) -> Optional[AgentApproval]:
        """
        The approval as stored now.
        """

        async with self.services() as bridge:
            return await bridge.approvals.approvals.get(approval_id)

    async def cancel_task(self, task_id: int, reason: str) -> Any:
        """
        Cancel the task as the user would (budget, configuration changes).
        """

        async with self.services() as bridge:
            return await bridge.tasks.cancel(None, task_id, reason)
