"""
The Bridge inbox as an MCP resource.

`phantom://bridge/inbox` is the calling agent's inbox: messages waiting
for it and its open tasks. Clients on the 2026-07-28 protocol may listen
for its `resources/updated` notifications (the event bridge maps every
Bridge event to this URI); the notification names the URI only, and the
read is the reader's own inbox. Reading it delivers the waiting messages,
like `bridge_inbox`.
"""

from typing import Any, Dict

from app.core.agents.context import current_principal
from app.core.agents.permissions import Action, Resource
from app.mcp.resources.registry import resource
from app.mcp.toolkit import Toolkit


BRIDGE_INBOX = 'phantom://bridge/inbox'

INBOX_LIMIT = 50


def register(toolkit: Toolkit) -> None:
    """
    Register the Bridge resources.

    Args:
        toolkit: Tool registry bound to the runtime.
    """

    @resource(
        toolkit, BRIDGE_INBOX, 'bridge inbox',
        'Messages waiting for you and your open Bridge tasks. Changes on every message, task or approval event of your conversations.',
        requires=(Resource.BRIDGE, Action.READ),
    )
    async def bridge_inbox() -> Dict[str, Any]:
        """
        The calling agent's inbox.
        """

        async with toolkit.services() as services:
            return await services.bridge.inbox.inbox(current_principal(), INBOX_LIMIT)
