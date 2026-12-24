"""
What an authorization change does to an agent's Bridge work.

When the user revokes or rotates a token, edits its grants or workspace, or
disconnects an agent, the work handed to the affected agents stops: their
open tasks are cancelled (`authorization_changed`), their pending
approvals expire, and messages still queued for them fail. Nothing
resumes silently under the new authorization; the user requeues what
should continue (retry a message, create the task again).

The Phase A services call `withdraw` inside their own transaction, commit,
then `publish`; their open Bridge streams are closed with the token's or
agent's other streams (`AgentStreams.close`).
"""

from typing import Iterable

from app.core.bridge.protocol import Delivery, EventType
from app.core.bridge.tasks import OPEN, TaskState
from app.services.agents.status import utc_now
from app.services.bridge.messages import MessageService
from app.services.bridge.task_base import RELEASED
from app.services.bridge.tasks import TaskService


REASON = 'authorization_changed'


class BridgeWithdrawal(TaskService):
    """
    Stops the Bridge work of agents whose authorization changed.
    """

    async def withdraw(self, agent_ids: Iterable[int], reason: str = REASON) -> int:
        """
        Cancel tasks, expire approvals and fail queued messages of agents,
        in the current transaction (the caller commits, then publishes).

        Args:
            agent_ids: Registry ids of the affected agents.
            reason: Recorded reason.

        Returns:
            Number of tasks, approvals and messages changed.
        """

        agents = sorted(set(agent_ids))

        if not agents:
            return 0

        now = utc_now()
        changed = 0

        for task in await self.tasks.in_states([state.value for state in OPEN], agents):
            await self.transition(task, TaskState.CANCELLED, {**RELEASED, 'cancel_requested_at': now, 'completed_at': now}, reason)
            changed += 1

        for approval in await self.approvals.pending(agent_ids=agents):
            await self.expire_approvals_of(approval, reason)
            changed += 1

        messages = self.share(MessageService)

        for agent_id in agents:
            for message in await self.messages.queued_for(agent_id, 10_000):
                conversation = await self.conversations.get(message.conversation_id)

                await self.messages.update(message, {'delivery': Delivery.FAILED.value, 'failed_reason': reason, 'failed_at': now})
                await messages.record(EventType.MESSAGE_FAILED, message, conversation, reason=reason)
                changed += 1

        return changed

    async def expire_approvals_of(self, approval, reason: str) -> None:
        """
        Expire one pending approval.
        """

        if approval.task_id is not None:
            await self.expire_approvals(approval.task_id, reason)

            return

        await self.approvals.decide(approval.id, {'state': 'expired', 'decided_at': utc_now(), 'note': reason})
        await self.session.refresh(approval)

        await self.log.record(
            EventType.APPROVAL_DECIDED,
            {'approval_id': approval.id, 'task_id': None, 'state': 'expired', 'reason': reason},
            agent_id        = approval.requested_by_agent_id,
            conversation_id = approval.conversation_id,
        )

    async def agent_status(self, agent_id: int, public_id: str, status: str) -> None:
        """
        Record `agent.status` for an agent in the current transaction.
        """

        await self.log.record(
            EventType.AGENT_STATUS,
            {'agent_id': public_id, 'status': status},
            agent_id = agent_id,
        )
