"""
Reading the Bridge event log for one reader.

The user reads every event. An agent reads the events that concern it
(`agent_id`) in workspace it may reach. Stored payloads hold ids and small
fields; reading attaches the current object (`message`, `task`,
`conversation`, `approval`), a task's references filtered for the reader.
"""

from typing import Any, Dict, List, Optional

from app.core.agents.principal import Principal
from app.models import AgentEvent
from app.runtime.bridge_hub import Ephemeral
from app.schemas.bridge import EventRead, PollRead
from app.services.bridge.access import BridgeAccess, is_user
from app.services.bridge.views import approval_read, conversation_read, message_read, task_read


BATCH = 200


def sees(principal: Optional[Principal], event: Ephemeral) -> bool:
    """
    Whether a reader receives an ephemeral event.
    """

    if is_user(principal):
        return True

    return principal.agent_id in event.agent_ids


class EventReadService(BridgeAccess):
    """
    Event log reads.
    """

    async def read(self, principal: Optional[Principal], cursor: int, limit: int = BATCH) -> PollRead:
        """
        Events after a cursor for one reader.

        Args:
            principal: Reader.
            cursor: Last event id the reader has.
            limit: Most events.

        Returns:
            The events, the new cursor, and `reset` when the cursor is
            older than the oldest kept event.
        """

        agent_id = None if is_user(principal) else self.agent_id_of(principal)
        oldest = await self.events.oldest()
        rows = await self.events.after(cursor, limit, agent_id)

        return PollRead(
            events = await self.hydrated(principal, rows),
            cursor = rows[-1].id if rows else cursor,
            reset  = cursor > 0 and oldest > cursor + 1,
        )

    async def hydrated(self, principal: Optional[Principal], rows: List[AgentEvent]) -> List[EventRead]:
        """
        Events with their current objects attached.
        """

        def ids(key: str) -> List[int]:
            """
            The ids a payload field names across the rows.
            """

            return sorted({row.payload.get(key) for row in rows if isinstance(row.payload.get(key), int)})

        messages = {row.id: row for row in await self.messages.list(self.messages.model.id.in_(ids('message_id')))} if ids('message_id') else {}
        tasks = {row.id: row for row in await self.tasks.list(self.tasks.model.id.in_(ids('task_id')))} if ids('task_id') else {}
        conversations = {row.id: row for row in await self.conversations.list(self.conversations.model.id.in_(ids('conversation_id')))} if ids('conversation_id') else {}
        approvals = {row.id: row for row in await self.approvals.list(self.approvals.model.id.in_(ids('approval_id')))} if ids('approval_id') else {}

        agents = [message.sender_agent_id for message in messages.values()]
        agents += [agent for task in tasks.values() for agent in (task.requested_by_agent_id, task.assigned_agent_id)]
        agents += [agent for row in conversations.values() for agent in (row.agent_id, row.created_by_agent_id)]
        agents += [approval.requested_by_agent_id for approval in approvals.values()]
        public = await self.public_ids(agents)

        events: List[EventRead] = []

        for row in rows:
            data: Dict[str, Any] = dict(row.payload or {})
            prefix = row.type.split('.', 1)[0]

            if prefix == 'message' and data.get('message_id') in messages:
                data['message'] = message_read(messages[data['message_id']], public).model_dump(mode='json')

            elif prefix == 'task' and data.get('task_id') in tasks:
                data['task'] = task_read(tasks[data['task_id']], public, None if is_user(principal) else principal).model_dump(mode='json')

            elif prefix == 'conversation' and data.get('conversation_id') in conversations:
                data['conversation'] = conversation_read(conversations[data['conversation_id']], public).model_dump(mode='json')

            elif prefix == 'approval' and data.get('approval_id') in approvals:
                data['approval'] = approval_read(approvals[data['approval_id']], public).model_dump(mode='json')

            events.append(EventRead(
                id              = row.id,
                type            = row.type,
                conversation_id = row.conversation_id,
                created_at      = row.created_at,
                data            = data,
            ))

        return events
