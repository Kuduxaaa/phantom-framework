"""
Approval use cases: an agent asks, the user decides, unanswered requests
expire.

Asking for a running task (under its lease) moves it to
`awaiting_approval`, where its lease does not run out; the conversation
gets an `approval_request` message naming the operation, the resources
and the grant it relies on. Only the user decides. Either decision
returns the task to `running` with a fresh lease and posts an
`approval_response` message; the agent reads the decision and goes on
or fails the task. An expired request fails its task
(`approval_expired`).
"""

from datetime import timedelta
from typing import List, Optional

from app.core.agents.permissions import Action
from app.core.agents.principal import Principal
from app.core.bridge.protocol import EventType, MessageType
from app.core.bridge.refs import stored_refs
from app.core.bridge.tasks import TaskState
from app.core.exceptions import InvalidStateError, InvalidValueError, NotFoundError
from app.models import AgentApproval, AgentConversation
from app.repositories.bridge_task import STANDING
from app.schemas.bridge import ApprovalCreate, ApprovalRead, MessageCreate
from app.services.agents.status import utc_now
from app.services.bridge.access import BridgeAccess, is_user, sender_key
from app.services.bridge.messages import MessageService
from app.services.bridge.task_base import TaskBase
from app.services.bridge.views import approval_read


class ApprovalService(BridgeAccess):
    """
    Approval use cases.
    """

    async def read(self, approval: AgentApproval) -> ApprovalRead:
        """
        API representation.
        """

        return approval_read(approval, await self.public_ids([approval.requested_by_agent_id]))

    async def recorded(self, type: EventType, approval: AgentApproval) -> None:
        """
        Record an approval event carrying the approval.
        """

        await self.log.record(
            type,
            {'approval_id': approval.id, 'task_id': approval.task_id, 'state': approval.state},
            agent_id        = approval.requested_by_agent_id,
            conversation_id = approval.conversation_id,
            data            = {'approval': (await self.read(approval)).model_dump(mode='json')},
        )

    async def post(self, principal: Optional[Principal], conversation: Optional[AgentConversation], type: MessageType, text: str, approval: AgentApproval) -> Optional[int]:
        """
        Post an approval message into the conversation, if there is one.
        """

        if conversation is None:
            return None

        messages = self.share(MessageService)
        payload = MessageCreate(type=type, content=text, refs=approval.resources or [], task_id=approval.task_id)
        message = await messages.store(conversation, principal, sender_key(principal), payload, None)

        await messages.record(EventType.MESSAGE_CREATED, message, conversation, approval_id=approval.id)

        return message.id

    async def request(self, principal: Optional[Principal], payload: ApprovalCreate) -> ApprovalRead:
        """
        Ask the user to decide on an operation.

        Raises:
            InvalidValueError: Neither a conversation nor a task.
            ConflictError / InvalidStateError: The task's lease is not
                current, or it is not running.
        """

        agent_id = self.agent_id_of(principal)
        tasks = self.share(TaskBase)
        task = await tasks.task(principal, payload.task_id, Action.UPDATE) if payload.task_id else None
        conversation_id = payload.conversation_id or (task.conversation_id if task is not None else None)

        if task is None and conversation_id is None:
            raise InvalidValueError('An approval names a conversation or a task', details={'field': 'conversation_id'})

        conversation = await self.conversation(principal, conversation_id, Action.CREATE) if conversation_id else None

        self.check(principal, Action.CREATE)

        if task is not None:
            tasks.leased(task, payload.lease_id or '')

            if task.state != TaskState.RUNNING.value:
                raise InvalidStateError('Report progress (start the task) before asking for an approval', details={'task_id': task.id})

        minutes = self.runtime.settings.BRIDGE_APPROVAL_MINUTES
        expires = utc_now() + (timedelta(seconds=payload.expires_in) if payload.expires_in else timedelta(minutes=minutes))

        approval = await self.approvals.add(AgentApproval(
            conversation_id       = conversation.id if conversation is not None else None,
            task_id               = task.id if task is not None else None,
            requested_by_agent_id = agent_id,
            operation             = payload.operation,
            resources             = stored_refs(payload.resources),
            grant                 = payload.grant,
            reason                = payload.reason,
            expires_at            = expires,
        ))

        if task is not None:
            await tasks.transition(task, TaskState.AWAITING_APPROVAL, {'lease_expires_at': None}, 'approval', lease_id=payload.lease_id)

        text = f'Approval requested: {payload.operation}' + (f' (needs {payload.grant})' if payload.grant else '') + (f'\n\n{payload.reason}' if payload.reason else '')
        message_id = await self.post(principal, conversation, MessageType.APPROVAL_REQUEST, text, approval)

        await self.approvals.update(approval, {'message_id': message_id})
        await self.recorded(EventType.APPROVAL_REQUESTED, approval)
        await self.commit_and_publish()

        return await self.read(approval)

    async def decide(self, principal: Optional[Principal], approval_id: int, approve: bool, note: Optional[str] = None, always: bool = False) -> ApprovalRead:
        """
        Approve or deny (user only). `always` lets later calls of the
        same operation in the conversation run without asking.

        Raises:
            InvalidStateError: The approval is not pending any more.
            InvalidValueError: `always` outside a model's conversation.
        """

        self.user_only(principal, 'decide an approval')

        approval = await self.approval(principal, approval_id)
        state = 'approved' if approve else 'denied'
        conversation = await self.conversations.get(approval.conversation_id) if approval.conversation_id else None

        if always and (conversation is None or conversation.provider_id is None):
            raise InvalidValueError('Only a conversation with a model can always allow a call', details={'field': 'always'})

        if not await self.approvals.decide(approval.id, {'state': state, 'decided_at': utc_now(), 'decided_by': STANDING if always else 'user', 'note': note}):
            raise InvalidStateError(f'Approval {approval_id} is {approval.state}', details={'approval_id': approval_id, 'state': approval.state})

        await self.session.refresh(approval)

        tasks = self.share(TaskBase)
        task = await self.tasks.get(approval.task_id) if approval.task_id else None

        if task is not None and task.state == TaskState.AWAITING_APPROVAL.value:
            await tasks.transition(task, TaskState.RUNNING, {'lease_expires_at': tasks.lease_until(None)}, state)

        text = f'{"Approved" if approve else "Denied"}: {approval.operation}' + (' (always in this conversation)' if always else '') + (f'\n\n{note}' if note else '')

        await self.post(principal, conversation, MessageType.APPROVAL_RESPONSE, text, approval)
        await self.recorded(EventType.APPROVAL_DECIDED, approval)
        await self.commit_and_publish()

        return await self.read(approval)

    async def approval(self, principal: Optional[Principal], approval_id: int) -> AgentApproval:
        """
        An approval the caller may see: the user any, an agent its own.

        Raises:
            NotFoundError: Unknown, or another agent's approval.
        """

        approval = await self.approvals.get(approval_id)

        if approval is None or (not is_user(principal) and approval.requested_by_agent_id != principal.agent_id):
            raise NotFoundError('Approval', approval_id)

        self.check(principal, Action.READ)

        return approval

    async def get(self, principal: Optional[Principal], approval_id: int) -> ApprovalRead:
        """
        One approval.
        """

        return await self.read(await self.approval(principal, approval_id))

    async def standing(self, principal: Optional[Principal], conversation_id: int) -> List[ApprovalRead]:
        """
        What the user always allows in a conversation.
        """

        conversation = await self.conversation(principal, conversation_id, Action.READ)

        return [await self.read(row) for row in await self.approvals.standing(conversation.id)]

    async def page(self, principal: Optional[Principal], states: tuple = (), limit: int = 50) -> List[ApprovalRead]:
        """
        Approvals of a workspace, newest first; an agent sees its own.
        """

        self.check(principal, Action.READ)

        agent_id = None if is_user(principal) else self.agent_id_of(principal)
        rows = await self.approvals.page(states, agent_id, min(max(limit, 1), 200))

        return [await self.read(row) for row in rows]
