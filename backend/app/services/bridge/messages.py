"""
Message use cases: send (idempotent), list after a sequence number,
deliver (acknowledging, failing and retrying are in `delivery`).

Delivery: a message to an agent or a provider is `queued` until its
recipient fetches it (listing the conversation, the MCP inbox) or
acknowledges it; then `delivered`. A message to the user is delivered
when stored. A queued message never disappears while its agent is away;
the recipient may fail it with a reason, the user may retry a failed one.
"""

from typing import List, Optional, Tuple

from sqlalchemy.exc import IntegrityError

from app.core.agents.permissions import Action
from app.core.agents.principal import Principal
from app.core.bridge.protocol import AGENT_TYPES, MAX_PAGE, USER_TYPES, Delivery, EventType
from app.core.bridge.refs import stored_refs
from app.core.exceptions import InvalidStateError, InvalidValueError, NotFoundError
from app.models import AgentConversation, AgentMessage
from app.schemas.bridge import MessageCreate, MessagePage, MessageRead
from app.services.agents.status import utc_now
from app.services.bridge.access import BridgeAccess, is_user, sender_key
from app.services.bridge.views import message_read


class MessageService(BridgeAccess):
    """
    Message use cases.
    """

    async def read(self, message: AgentMessage) -> MessageRead:
        """
        API representation.
        """

        return message_read(message, await self.public_ids([message.sender_agent_id]))

    async def record(self, type: EventType, message: AgentMessage, conversation: AgentConversation, **payload) -> None:
        """
        Record a message event carrying the message.
        """

        row = await self.log.record(
            type,
            {'message_id': message.id, 'conversation_id': message.conversation_id, 'seq': message.seq, 'delivery': message.delivery, **payload},
            agent_id     = conversation.agent_id,
            conversation = conversation,
        )

        self.log.attach(row, {'message': (await self.read(message)).model_dump(mode='json')})

    async def send(
        self,
        principal:       Optional[Principal],
        conversation_id: int,
        payload:         MessageCreate,
        idempotency_key: Optional[str],
    ) -> Tuple[MessageRead, bool]:
        """
        Store a message from the caller.

        Args:
            principal: Sender; its identity is the message's sender.
            conversation_id: Conversation.
            payload: Type, content, references, task, streaming.
            idempotency_key: Repeating a send with the same key returns
                the first message.

        Returns:
            (message, whether it was created now).

        Raises:
            InvalidValueError: A type the sender may not send, empty
                content, or a task of another conversation.
            InvalidStateError: The conversation is archived.
        """

        conversation = await self.conversation(principal, conversation_id, Action.CREATE)
        key = sender_key(principal)

        if idempotency_key:
            existing = await self.messages.by_key(conversation.id, key, idempotency_key)

            if existing is not None:
                return await self.read(existing), False

        self.checked_type(principal, payload)

        if conversation.archived_at is not None:
            raise InvalidStateError('The conversation is archived; restore it to send', details={'conversation_id': conversation.id})

        if payload.task_id is not None:
            await self.checked_task(conversation, payload.task_id)

        conversation_key = conversation.id

        try:
            message = await self.store(conversation, principal, key, payload, idempotency_key)

        except IntegrityError:
            await self.session.rollback()
            self.log.discard()

            existing = await self.messages.by_key(conversation_key, key, idempotency_key) if idempotency_key else None

            if existing is None:
                raise

            return await self.read(existing), False

        await self.record(EventType.MESSAGE_CREATED, message, conversation)
        await self.commit_and_publish()

        return await self.read(message), True

    async def store(
        self,
        conversation:    AgentConversation,
        principal:       Optional[Principal],
        key:             str,
        payload:         MessageCreate,
        idempotency_key: Optional[str],
    ) -> AgentMessage:
        """
        Number and store a message in the current transaction.
        """

        now = utc_now()
        seq = await self.conversations.next_seq(conversation.id)
        to_user = not is_user(principal)
        to_nobody = is_user(principal) and conversation.agent_id is None and conversation.provider_id is None
        delivered = (to_user or to_nobody) and not payload.streaming

        message = await self.messages.add(AgentMessage(
            conversation_id = conversation.id,
            seq             = seq,
            sender_kind     = 'user' if is_user(principal) else 'agent',
            sender_agent_id = None if is_user(principal) else principal.agent_id,
            sender_key      = key,
            type            = payload.type.value,
            content         = '' if payload.streaming else payload.content,
            refs            = stored_refs(payload.refs),
            task_id         = payload.task_id,
            delivery        = Delivery.DELIVERED.value if delivered else Delivery.QUEUED.value,
            delivered_at    = now if delivered else None,
            streaming       = payload.streaming,
            share_sensitive = payload.share_sensitive and is_user(principal),
            completed_at    = None if payload.streaming else now,
            idempotency_key = idempotency_key,
        ))

        await self.conversations.update(conversation, {'last_seq': seq, 'last_message_at': now})

        if payload.streaming:
            self.state.streams[message.id] = ''

        return message

    @staticmethod
    def checked_type(principal: Optional[Principal], payload: MessageCreate) -> None:
        """
        Refuse a type the sender may not send, or empty content.

        Raises:
            InvalidValueError: Approval messages (created by the approval
                routes), agent-only types from the user, empty text.
        """

        allowed = USER_TYPES if is_user(principal) else AGENT_TYPES

        if payload.type not in allowed:
            raise InvalidValueError(
                f'{payload.type.value} messages cannot be sent here',
                details = {'field': 'type', 'allowed': sorted(kind.value for kind in allowed)},
            )

        if not payload.streaming and not payload.content.strip() and not payload.refs:
            raise InvalidValueError('A message needs content or references', details={'field': 'content'})

    async def checked_task(self, conversation: AgentConversation, task_id: int) -> None:
        """
        Refuse a task of another conversation.
        """

        task = await self.tasks.get(task_id)

        if task is None or task.conversation_id not in (None, conversation.id):
            raise InvalidValueError(f'Task {task_id} does not belong to this conversation', details={'field': 'task_id'})

    async def page(self, principal: Optional[Principal], conversation_id: int, after_seq: int = 0, limit: int = 50) -> MessagePage:
        """
        Messages after a sequence number. The recipient agent's queued
        messages among them become delivered.
        """

        conversation = await self.conversation(principal, conversation_id)
        rows = await self.messages.after_seq(conversation.id, max(after_seq, 0), min(max(limit, 1), MAX_PAGE))

        if not is_user(principal):
            mine = sender_key(principal)
            await self.deliver(conversation, [row for row in rows if row.sender_key != mine and row.delivery == Delivery.QUEUED.value])

        await self.public_ids(row.sender_agent_id for row in rows)

        items = [message_read(row, self._public) for row in rows]

        return MessagePage(items=items, next_after_seq=rows[-1].seq if rows else max(after_seq, 0))

    async def deliver(self, conversation: AgentConversation, rows: List[AgentMessage]) -> List[int]:
        """
        Mark messages delivered, record their events, commit and announce.
        """

        now = utc_now()
        changed = await self.messages.deliver([row.id for row in rows], now)

        for row in rows:
            if row.id in changed:
                row.delivery, row.delivered_at = Delivery.DELIVERED.value, now
                await self.record(EventType.MESSAGE_DELIVERED, row, conversation)

        if changed:
            await self.commit_and_publish()

        return changed

    async def own(self, principal: Optional[Principal], message_id: int, action: Action) -> Tuple[AgentMessage, AgentConversation]:
        """
        A message and its conversation, if the caller may act on it.
        """

        message = await self.messages.get(message_id)

        if message is None:
            raise NotFoundError('Message', message_id)

        try:
            conversation = await self.conversation(principal, message.conversation_id, action)

        except NotFoundError:
            raise NotFoundError('Message', message_id) from None

        return message, conversation

