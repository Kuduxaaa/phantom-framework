"""
Task use cases of the requester and the user: create, list, read,
cancel, pause and resume.

The user hands a task to the conversation's agent (or names one); an
agent's own tasks are assigned to itself. Cancelling works from any open
state for the user and the requesting agent and expires the task's
pending approvals; pausing and resuming are the user's.
"""

from typing import List, Optional

from app.core.agents.permissions import Action
from app.core.agents.principal import Principal
from app.core.bridge.protocol import MAX_PAGE, EventType
from app.core.bridge.refs import stored_refs
from app.core.bridge.tasks import TaskState
from app.core.exceptions import InvalidValueError, PermissionDeniedError
from app.models import AgentTask
from app.repositories import TaskFilter
from app.schemas.bridge import TaskCreate, TaskRead
from app.services.agents.status import aware, utc_now
from app.services.bridge.access import is_user
from app.services.bridge.task_base import RELEASED, TaskBase
from app.services.bridge.views import approval_read


class TaskService(TaskBase):
    """
    Requester and user task use cases.
    """

    async def create(self, principal: Optional[Principal], payload: TaskCreate) -> TaskRead:
        """
        Queue a task.

        Raises:
            PermissionDeniedError: An agent without `bridge.create` or the vault.
            NotFoundError: Unknown vault, conversation or agent.
            InvalidValueError: A conversation of another vault, a deadline
                in the past.
        """

        self.check(principal, Action.CREATE, payload.vault_id)

        await self.vault_exists(payload.vault_id)

        conversation = await self.conversation(principal, payload.conversation_id, Action.CREATE) if payload.conversation_id else None

        if conversation is not None and conversation.vault_id != payload.vault_id:
            raise InvalidValueError('The conversation belongs to another workspace', details={'field': 'conversation_id'})

        if is_user(principal):
            named = (await self.agent_by_public_id(payload.assigned_agent_id)).id if payload.assigned_agent_id else None
            assigned = named or (conversation.agent_id if conversation is not None else None)
        else:
            assigned = self.agent_id_of(principal)

        deadline = aware(payload.deadline_at)

        if deadline is not None and deadline <= utc_now():
            raise InvalidValueError('The deadline is in the past', details={'field': 'deadline_at'})

        task = await self.tasks.add(AgentTask(
            vault_id              = payload.vault_id,
            conversation_id       = conversation.id if conversation is not None else None,
            requested_by_kind     = 'user' if is_user(principal) else 'agent',
            requested_by_agent_id = None if is_user(principal) else principal.agent_id,
            assigned_agent_id     = assigned,
            action                = payload.action,
            instructions          = payload.instructions,
            context_refs          = stored_refs(payload.context_refs),
            max_attempts          = payload.max_attempts,
            deadline_at           = deadline,
            sensitive             = payload.sensitive,
        ))

        await self.recorded(task, None, 'created')
        await self.commit_and_publish()

        return await self.read(task, principal)

    async def page(
        self,
        principal:       Optional[Principal],
        vault_id:        int,
        states:          Optional[List[TaskState]] = None,
        conversation_id: Optional[int] = None,
        limit:           int = 50,
    ) -> List[TaskRead]:
        """
        Tasks of a vault, newest first; an agent sees its own and the
        unassigned ones.
        """

        self.check(principal, Action.READ, vault_id)

        criteria = TaskFilter(
            vault_id        = vault_id,
            states          = tuple(state.value for state in states or ()),
            conversation_id = conversation_id,
            agent_id        = None if is_user(principal) else self.agent_id_of(principal),
            unassigned      = not is_user(principal),
            limit           = min(max(limit, 1), MAX_PAGE),
        )

        rows = await self.tasks.page(criteria)

        await self.public_ids([agent for row in rows for agent in (row.requested_by_agent_id, row.assigned_agent_id)])

        return [await self.read(row, principal) for row in rows]

    async def get(self, principal: Optional[Principal], task_id: int) -> TaskRead:
        """
        One task.
        """

        return await self.read(await self.task(principal, task_id), principal)

    async def cancel(self, principal: Optional[Principal], task_id: int, reason: Optional[str] = None) -> TaskRead:
        """
        Cancel an open task (the user, or the agent that requested it).

        Raises:
            PermissionDeniedError: An agent that did not request it.
            InvalidStateError: The task is final.
        """

        task = await self.task(principal, task_id, Action.UPDATE)

        if not is_user(principal) and task.requested_by_agent_id != principal.agent_id:
            raise PermissionDeniedError('Only the user or the requesting agent can cancel a task', details={'reason': 'requester'})

        now = utc_now()

        await self.transition(task, TaskState.CANCELLED, {**RELEASED, 'cancel_requested_at': now, 'completed_at': now}, reason or 'user')
        await self.expire_approvals(task.id, 'task_cancelled')
        await self.commit_and_publish()

        return await self.read(task, principal)

    async def pause(self, principal: Optional[Principal], task_id: int) -> TaskRead:
        """
        Pause an open task (user only); its lease ends.
        """

        self.user_only(principal, 'pause a task')

        task = await self.task(principal, task_id)

        await self.transition(task, TaskState.PAUSED, dict(RELEASED), 'user')
        await self.commit_and_publish()

        return await self.read(task)

    async def resume(self, principal: Optional[Principal], task_id: int) -> TaskRead:
        """
        Queue a paused task again (user only).
        """

        self.user_only(principal, 'resume a task')

        task = await self.task(principal, task_id)

        await self.transition(task, TaskState.QUEUED, dict(RELEASED), 'resumed')
        await self.commit_and_publish()

        return await self.read(task)

    async def expire_approvals(self, task_id: int, note: str) -> None:
        """
        Expire a task's pending approvals in the current transaction.
        """

        for approval in await self.approvals.pending(task_id=task_id):
            if await self.approvals.decide(approval.id, {'state': 'expired', 'decided_at': utc_now(), 'note': note}):
                await self.session.refresh(approval)
                await self.log.record(
                    EventType.APPROVAL_DECIDED,
                    {'approval_id': approval.id, 'task_id': task_id, 'state': 'expired', 'reason': note},
                    vault_id        = approval.vault_id,
                    agent_id        = approval.requested_by_agent_id,
                    conversation_id = approval.conversation_id,
                    data            = {'approval': approval_read(approval, await self.public_ids([approval.requested_by_agent_id])).model_dump(mode='json')},
                )

