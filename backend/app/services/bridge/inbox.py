"""
The inbox of an agent that speaks only MCP: messages waiting for it and
its open tasks, so it can check for work without a Bridge stream.

Reading the inbox delivers the messages it returns, exactly like listing
a conversation does over the Bridge API.
"""

from collections import defaultdict
from typing import Any, Dict, List, Optional

from app.core.agents.permissions import Action
from app.core.agents.principal import Principal
from app.core.bridge.tasks import OPEN
from app.services.bridge.messages import MessageService
from app.services.bridge.task_base import TaskBase


class InboxService(MessageService):
    """
    The MCP inbox.
    """

    async def inbox(self, principal: Optional[Principal], limit: int = 20) -> Dict[str, Any]:
        """
        Waiting messages (now delivered) and open tasks of the calling agent.

        Args:
            principal: The agent.
            limit: Most messages and most tasks.

        Returns:
            {agent_id, messages: [...], tasks: [...], more_messages}.
        """

        self.check(principal, Action.READ)

        agent_id = self.agent_id_of(principal)
        waiting = await self.messages.queued_for(agent_id, limit + 1)
        more = len(waiting) > limit
        waiting = waiting[:limit]
        by_conversation = defaultdict(list)

        for message in waiting:
            by_conversation[message.conversation_id].append(message)

        for conversation_id, rows in by_conversation.items():
            await self.deliver(await self.conversations.get(conversation_id), rows)

        tasks = self.share(TaskBase)
        open_tasks = (await self.tasks.in_states([state.value for state in OPEN], [agent_id]))[:limit]

        messages: List[Dict[str, Any]] = [(await self.read(message)).model_dump(mode='json') for message in waiting]

        return {
            'agent_id':      await self.public_id(agent_id),
            'messages':      messages,
            'more_messages': more,
            'tasks':         [(await tasks.read(task, principal)).model_dump(mode='json') for task in open_tasks],
        }
