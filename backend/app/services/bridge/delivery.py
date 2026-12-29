"""
Delivery use cases of messages: the recipient acknowledges or fails a
message, the user retries a failed one or edits one they sent.

Editing goes back to the message: its text changes, every message after
it is removed with the tasks and approvals of the work that followed
(tasks newer than any the kept messages belong to) and the helper
conversations opened since, the conversation's numbering continues from the message,
and it is queued for its provider again. It is refused with an agent
that connects on its own (it already read the message; nothing takes
that back) and while work of the conversation is still running.
"""

from typing import List, Optional

from sqlalchemy import delete, func, select

from app.core.agents.permissions import Action
from app.core.agents.principal import Principal
from app.core.bridge.protocol import Delivery, EventType, MessageType
from app.core.bridge.tasks import FINAL, TaskState
from app.core.exceptions import InvalidStateError, NotFoundError
from app.models import AgentApproval, AgentConversation, AgentMessage, AgentTask
from app.schemas.bridge import MessageRead
from app.services.agents.status import utc_now
from app.services.bridge.access import sender_key
from app.services.bridge.messages import MessageService


class DeliveryService(MessageService):
    """
    Acknowledge, fail and retry messages.
    """

    async def ack(self, principal: Optional[Principal], message_ids: List[int]) -> List[int]:
        """
        Acknowledge messages the calling agent received.

        Returns:
            The ids that moved to delivered.
        """

        self.agent_id_of(principal)

        delivered: List[int] = []

        for message_id in dict.fromkeys(message_ids):
            message = await self.messages.get(message_id)

            if message is None:
                raise NotFoundError('Message', message_id)

            conversation = await self.conversation(principal, message.conversation_id, Action.UPDATE)

            if message.sender_key != sender_key(principal):
                delivered += await self.deliver(conversation, [message])

        return delivered

    async def fail(self, principal: Optional[Principal], message_id: int, reason: str) -> MessageRead:
        """
        The recipient agent could not process a message.

        Raises:
            InvalidStateError: Its own message, or already failed.
        """

        self.agent_id_of(principal)

        message, conversation = await self.own(principal, message_id, Action.UPDATE)

        if message.sender_key == sender_key(principal) or message.delivery == Delivery.FAILED.value:
            raise InvalidStateError('Only a received, unfailed message can be failed', details={'message_id': message_id})

        await self.messages.update(message, {'delivery': Delivery.FAILED.value, 'failed_reason': reason, 'failed_at': utc_now()})
        await self.record(EventType.MESSAGE_FAILED, message, conversation, reason=reason)
        await self.commit_and_publish()

        return await self.read(message)

    async def retry(self, principal: Optional[Principal], message_id: int) -> MessageRead:
        """
        Queue a failed message of the user again (user only).

        Raises:
            InvalidStateError: The message did not fail or is not the user's.
        """

        self.user_only(principal, 'retry a message')

        message, conversation = await self.own(principal, message_id, Action.UPDATE)

        if message.delivery != Delivery.FAILED.value or message.sender_key != 'user':
            raise InvalidStateError('Only a failed message of the user can be retried', details={'message_id': message_id})

        await self.messages.update(message, {
            'delivery':      Delivery.QUEUED.value,
            'failed_reason': None,
            'failed_at':     None,
            'attempts':      (message.attempts or 0) + 1,
        })

        await self.record(EventType.MESSAGE_RETRIED, message, conversation)
        await self.commit_and_publish()

        return await self.read(message)

    async def edit(self, principal: Optional[Principal], message_id: int, content: str) -> MessageRead:
        """
        Change a message the user sent and go back to it (user only).

        Args:
            principal: Caller.
            message_id: A text message of the user.
            content: Its new text.

        Returns:
            The message, queued for its provider again.

        Raises:
            InvalidStateError: Not a text message of the user, an archived
                conversation, a conversation with an agent that connects
                on its own, or work that is still running.
        """

        self.user_only(principal, 'edit a message')

        message, conversation = await self.own(principal, message_id, Action.UPDATE)

        if message.sender_key != 'user' or message.type != MessageType.TEXT.value:
            raise InvalidStateError('Only a text message of the user can be edited', details={'message_id': message_id})

        if conversation.archived_at is not None:
            raise InvalidStateError('The conversation is archived; restore it to edit', details={'conversation_id': conversation.id})

        if conversation.agent_id is not None and conversation.provider_id is None:
            raise InvalidStateError('This agent already read the message; send a new one instead', details={'message_id': message_id, 'reason': 'external_agent'})

        still = [state.value for state in TaskState if state not in FINAL and state is not TaskState.PAUSED]
        running = await self.session.execute(select(AgentTask.id).where(AgentTask.conversation_id == conversation.id, AgentTask.state.in_(still)).limit(1))

        if running.first() is not None:
            raise InvalidStateError('Stop the work in this conversation before editing', details={'conversation_id': conversation.id, 'reason': 'work_running'})

        mine = AgentMessage.conversation_id == conversation.id
        removed = list((await self.session.execute(select(AgentMessage.id).where(mine, AgentMessage.seq > message.seq))).scalars().all())
        kept = (await self.session.execute(select(func.max(AgentMessage.task_id)).where(mine, AgentMessage.seq <= message.seq))).scalar() or 0

        await self.session.execute(delete(AgentApproval).where(AgentApproval.conversation_id == conversation.id, AgentApproval.message_id.in_(removed)))
        await self.session.execute(delete(AgentMessage).where(mine, AgentMessage.seq > message.seq))
        await self.session.execute(delete(AgentTask).where(AgentTask.conversation_id == conversation.id, AgentTask.id > kept))
        await self.session.execute(delete(AgentConversation).where(AgentConversation.parent_id == conversation.id, AgentConversation.created_at >= message.created_at))

        for gone in removed:
            self.state.streams.pop(gone, None)

        now = utc_now()
        answered = conversation.provider_id is not None

        await self.messages.update(message, {
            'content':       content,
            'delivery':      Delivery.QUEUED.value if answered else Delivery.DELIVERED.value,
            'delivered_at':  None if answered else now,
            'failed_reason': None,
            'failed_at':     None,
        })

        await self.conversations.update(conversation, {'last_seq': message.seq, 'last_message_at': now})
        await self.record(EventType.MESSAGE_EDITED, message, conversation)
        await self.commit_and_publish()

        return await self.read(message)
