"""
Time-driven Bridge rules and restart recovery
(`docs/agents/bridge-protocol.md`, "Task states").

The sweep runs every `BRIDGE_SWEEP_SECONDS`:

- an expired lease returns its task to `queued`, or fails it
  (`lease_expired`) once `max_attempts` claims ran out;
- an open task past `deadline_at` expires (its pending approvals too);
- a pending approval past its expiry expires and fails its task
  (`approval_expired`);
- events beyond the newest `BRIDGE_EVENT_RETENTION`, or older than
  `BRIDGE_EVENT_MAX_DAYS`, are deleted.

Recovery runs once at start, before the sweep: messages that were being
streamed fail (`interrupted`); non-sensitive delivered and running tasks
return to `queued`; **sensitive ones are paused** (`restart`) and wait
for a person.
"""

from datetime import timedelta
from typing import Dict

from app.core.bridge.protocol import Delivery, EventType
from app.core.bridge.tasks import OPEN, TaskState
from app.core.exceptions import ConflictError, InvalidStateError
from app.services.agents.status import utc_now
from app.services.bridge.messages import MessageService
from app.services.bridge.tasks import TaskService
from app.services.bridge.task_base import RELEASED
from app.services.bridge.views import approval_read


class SweepService(TaskService):
    """
    Lease, deadline, approval and retention rules; restart recovery.
    """

    async def sweep(self) -> Dict[str, int]:
        """
        Apply every time-driven rule once and commit.

        Returns:
            How many tasks, approvals and events each rule changed.
        """

        counts = {
            'leases':    await self.expire_leases(),
            'deadlines': await self.expire_deadlines(),
            'approvals': await self.expire_pending(),
            'events':    await self.prune_events(),
        }

        await self.commit_and_publish()

        return counts

    async def expire_leases(self) -> int:
        """
        Requeue or fail tasks whose lease ran out.
        """

        now = utc_now()
        changed = 0

        for task in await self.tasks.lease_expired(now):
            final = (task.attempts or 0) >= (task.max_attempts or 1)
            target = TaskState.FAILED if final else TaskState.QUEUED
            values = {**RELEASED, 'error': {'code': 'lease_expired', 'message': 'The lease ran out'}, 'completed_at': now} if final else dict(RELEASED)

            try:
                await self.transition(task, target, values, 'lease_expired', lease_id=task.lease_id, expired=now)
                changed += 1

            except (ConflictError, InvalidStateError):
                continue

        return changed

    async def expire_deadlines(self) -> int:
        """
        Expire open tasks past their deadline.
        """

        now = utc_now()
        changed = 0

        for task in await self.tasks.past_deadline(now, [state.value for state in OPEN]):
            try:
                await self.transition(task, TaskState.EXPIRED, {**RELEASED, 'completed_at': now}, 'deadline')
                await self.expire_approvals(task.id, 'deadline')
                changed += 1

            except (ConflictError, InvalidStateError):
                continue

        return changed

    async def expire_pending(self) -> int:
        """
        Expire approvals nobody answered; their waiting tasks fail.
        """

        now = utc_now()
        changed = 0

        for approval in await self.approvals.pending_expired(now):
            if not await self.approvals.decide(approval.id, {'state': 'expired', 'decided_at': now, 'note': 'expired'}):
                continue

            await self.session.refresh(approval)

            await self.log.record(
                EventType.APPROVAL_DECIDED,
                {'approval_id': approval.id, 'task_id': approval.task_id, 'state': 'expired', 'reason': 'expired'},
                agent_id        = approval.requested_by_agent_id,
                conversation_id = approval.conversation_id,
                data            = {'approval': approval_read(approval, await self.public_ids([approval.requested_by_agent_id])).model_dump(mode='json')},
            )

            task = await self.tasks.get(approval.task_id) if approval.task_id else None

            if task is not None and task.state == TaskState.AWAITING_APPROVAL.value:
                error = {'code': 'approval_expired', 'message': f'Nobody decided on {approval.operation} in time'}
                await self.transition(task, TaskState.FAILED, {**RELEASED, 'error': error, 'completed_at': now}, 'approval_expired')

            changed += 1

        return changed

    async def prune_events(self) -> int:
        """
        Apply the event retention.
        """

        settings = self.runtime.settings
        before = utc_now() - timedelta(days=settings.BRIDGE_EVENT_MAX_DAYS)

        return await self.events.prune(settings.BRIDGE_EVENT_RETENTION, before)

    async def recover(self) -> Dict[str, int]:
        """
        Restart recovery, then one sweep.

        Returns:
            Messages failed, tasks requeued and paused, and the sweep counts.
        """

        messages = self.share(MessageService)
        failed = 0

        for message in await self.messages.streaming():
            conversation = await self.conversations.get(message.conversation_id)

            await self.messages.update(message, {
                'streaming':     False,
                'delivery':      Delivery.FAILED.value,
                'failed_reason': 'interrupted',
                'failed_at':     utc_now(),
            })

            self.state.streams.pop(message.id, None)

            if conversation is not None:
                await messages.record(EventType.MESSAGE_FAILED, message, conversation, reason='interrupted')

            failed += 1

        requeued = paused = 0

        for task in await self.tasks.in_states((TaskState.DELIVERED.value, TaskState.RUNNING.value)):
            if task.sensitive:
                await self.transition(task, TaskState.PAUSED, dict(RELEASED), 'restart')
                paused += 1
            else:
                await self.transition(task, TaskState.QUEUED, dict(RELEASED), 'restart')
                requeued += 1

        await self.commit_and_publish()

        return {'messages_failed': failed, 'tasks_requeued': requeued, 'tasks_paused': paused, **await self.sweep()}
