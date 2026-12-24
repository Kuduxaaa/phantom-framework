"""
Deleting chosen flows from history.

The tool is listed so an agent learns the operation exists and who may
run it: flows carry no record of who created them, so an agent cannot be
limited to its own replays or imports, and every call is refused with
"permission_denied" (deleting history stays a user decision, like a real
prune). The user deletes flows in the interface or over REST.
"""

from typing import Annotated, Any, Dict, List

from pydantic import Field

from app.core.agents.permissions import Action, Resource
from app.core.annotations.limits import MAX_BATCH_IDS
from app.mcp.toolkit import Toolkit
from app.mcp.tools.params import VaultId


def register(toolkit: Toolkit) -> None:
    """
    Register the flow delete tool.

    Args:
        toolkit: Tool registry bound to the runtime.
    """

    @toolkit.tool('flow_delete', requires=(Resource.HTTP_EVIDENCE, Action.DELETE), destructive=True)
    async def flow_delete(
        vault_id: VaultId,
        ids:      Annotated[List[Annotated[int, Field(ge=1)]], Field(min_length=1, max_length=MAX_BATCH_IDS, description='Flow ids (from flow_list).')],
    ) -> Dict[str, Any]:
        """
        Delete chosen flows of a vault with their annotations and WebSocket frames.

        Needs the http_evidence delete grant; this cannot be undone. Flows linked to a finding are kept.

        Returns:
            {deleted, ids, kept}.
        """

        async with toolkit.services() as services:
            result = await services.flow_deletes.delete(vault_id, ids)

        return result.model_dump()
