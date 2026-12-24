"""
Streamed messages: the contract between whoever writes an answer as it
is produced (an agent over the Bridge API, a provider runtime in Phase D)
and the interface.

1. The message is stored empty with `streaming: true` (`message.created`).
2. Each piece of text is an ephemeral `message.delta {message_id,
   conversation_id, offset, text}`: never stored, sent to open Bridge
   streams and to the interface (`bridge.delta`).
3. `finalize` stores the whole text (`message.completed`); a client that
   missed deltas reads the message itself.

The text streamed so far lives in `BridgeState.streams` only; a restart
fails open streams with reason `interrupted` (`recovery`).
"""

from typing import Optional

from app.core.agents.permissions import Action
from app.core.agents.principal import Principal
from app.core.bridge.protocol import MAX_CONTENT, Delivery, EventType, MessageType
from app.core.exceptions import ConflictError, InvalidStateError, InvalidValueError
from app.models import AgentConversation, AgentMessage
from app.runtime.bridge_hub import Ephemeral
from app.schemas.bridge import DeltaRead, MessageRead
from app.services.agents.status import utc_now
from app.services.bridge.access import sender_key
from app.services.bridge.messages import MessageService


class MessageStreamService(MessageService):
    """
    Streamed message use cases.
    """

    async def sent_by(self, principal: Optional[Principal], message_id: int):
        """
        A message of the caller and its conversation.

        Raises:
            InvalidStateError: Another sender's message.
        """

        message, conversation = await self.own(principal, message_id, Action.CREATE)

        if message.sender_key != sender_key(principal):
            raise InvalidStateError('Only the sender streams into a message', details={'message_id': message_id})

        return message, conversation

    async def append(self, principal: Optional[Principal], message_id: int, text: str, offset: Optional[int] = None) -> DeltaRead:
        """
        Stream a piece of text into the caller's open message.
        """

        message, conversation = await self.sent_by(principal, message_id)

        return await self.append_to(message, conversation, text, offset)

    async def append_to(self, message: AgentMessage, conversation: AgentConversation, text: str, offset: Optional[int] = None) -> DeltaRead:
        """
        Stream a piece of text into an open message (provider runtimes
        call this directly).

        Raises:
            InvalidStateError: The message is not streaming.
            ConflictError: `offset` is not the length streamed so far.
            InvalidValueError: The text would exceed the content bound.
        """

        if not message.streaming or message.id not in self.state.streams:
            raise InvalidStateError('The message is not streaming', details={'message_id': message.id})

        current = self.state.streams[message.id]

        if offset is not None and offset != len(current):
            raise ConflictError('The offset does not match the text streamed so far', details={'expected': len(current), 'offset': offset})

        if len(current) + len(text) > MAX_CONTENT:
            raise InvalidValueError(f'A message holds at most {MAX_CONTENT} characters', details={'field': 'text'})

        self.state.streams[message.id] = current + text

        self.log.transient(Ephemeral(
            type      = EventType.MESSAGE_DELTA.value,
            data      = {'message_id': message.id, 'conversation_id': message.conversation_id, 'offset': len(current), 'text': text},
            agent_ids = frozenset(agent for agent in (conversation.agent_id,) if agent is not None),
        ))

        await self.publish()

        return DeltaRead(message_id=message.id, offset=len(current), length=len(current) + len(text))

    async def finalize(self, principal: Optional[Principal], message_id: int, content: Optional[str] = None) -> MessageRead:
        """
        End the caller's stream and store the message.
        """

        message, conversation = await self.sent_by(principal, message_id)

        return await self.finalize_message(message, conversation, content)

    async def finalize_message(self, message: AgentMessage, conversation: AgentConversation, content: Optional[str] = None) -> MessageRead:
        """
        Store a streamed message's whole text (provider runtimes call this
        directly). A message to the user is delivered now; one to an agent
        stays queued until fetched.

        Raises:
            InvalidStateError: The message is not streaming.
        """

        if not message.streaming:
            raise InvalidStateError('The message is not streaming', details={'message_id': message.id})

        text = content if content is not None else self.state.streams.get(message.id, '')
        to_user = message.sender_kind != 'user'
        now = utc_now()

        await self.messages.update(message, {
            'content':      text,
            'streaming':    False,
            'completed_at': now,
            'delivery':     Delivery.DELIVERED.value if to_user else Delivery.QUEUED.value,
            'delivered_at': now if to_user else None,
        })

        self.state.streams.pop(message.id, None)

        await self.record(EventType.MESSAGE_COMPLETED, message, conversation)
        await self.commit_and_publish()

        return await self.read(message)

    async def begin_provider(self, conversation_id: int, type: MessageType = MessageType.TEXT, task_id: Optional[int] = None) -> AgentMessage:
        """
        Open a streamed message from the conversation's provider (the
        provider runtime; never reachable from a request).

        Raises:
            InvalidStateError: The conversation has no provider.
        """

        message = await self.provider_message(conversation_id, type, '', task_id, streaming=True)

        self.state.streams[message.id] = ''

        await self.record(EventType.MESSAGE_CREATED, message, await self.conversations.get(conversation_id))
        await self.commit_and_publish()

        return message

    async def post_provider(self, conversation_id: int, type: MessageType, content: str, task_id: Optional[int] = None, refs: Optional[list] = None) -> AgentMessage:
        """
        Store a complete message from the conversation's provider (tool
        calls, tool results, errors), delivered to the user at once.
        """

        message = await self.provider_message(conversation_id, type, content[:MAX_CONTENT], task_id, refs=refs)

        await self.record(EventType.MESSAGE_CREATED, message, await self.conversations.get(conversation_id))
        await self.commit_and_publish()

        return message

    async def provider_message(
        self,
        conversation_id: int,
        type:            MessageType,
        content:         str,
        task_id:         Optional[int],
        streaming:       bool = False,
        refs:            Optional[list] = None,
    ) -> AgentMessage:
        """
        Number and store a provider message in the current transaction.

        Raises:
            InvalidStateError: The conversation has no provider.
        """

        conversation = await self.conversation(None, conversation_id)

        if not conversation.provider_id:
            raise InvalidStateError('The conversation has no provider', details={'conversation_id': conversation_id})

        now = utc_now()
        seq = await self.conversations.next_seq(conversation.id)

        message = await self.messages.add(AgentMessage(
            conversation_id = conversation.id,
            seq             = seq,
            sender_kind     = 'provider',
            sender_agent_id = conversation.agent_id,
            sender_key      = f'provider:{conversation.provider_id}',
            type            = type.value,
            content         = content,
            refs            = refs or [],
            task_id         = task_id,
            delivery        = Delivery.QUEUED.value if streaming else Delivery.DELIVERED.value,
            delivered_at    = None if streaming else now,
            streaming       = streaming,
            completed_at    = None if streaming else now,
        ))

        await self.conversations.update(conversation, {'last_seq': seq, 'last_message_at': now})

        return message
