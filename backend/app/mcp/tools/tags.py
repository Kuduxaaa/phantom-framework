"""
Tag tools: list, create, rename or recolour, and delete a vault's tags.

Tags are vault-scoped labels for flows, targets and findings
(annotation_set, annotation_batch) and filter history (flow_list `tag`).
"""

from typing import Annotated, Any, Dict, List, Optional

from pydantic import Field

from app.core.agents.permissions import Action, Resource
from app.mcp.toolkit import Toolkit
from app.mcp.tools.annotation_params import Color, TagId
from app.mcp.tools.params import VaultId
from app.mcp.tools.payload_params import optional
from app.models import TagColor
from app.schemas.annotations import TagCreate, TagUpdate


TagName = Annotated[str, Field(description='Name, up to 48 characters, unique per workspace (case-insensitive); no commas.')]


def register(toolkit: Toolkit) -> None:
    """
    Register the tag tools.

    Args:
        toolkit: Tool registry bound to the runtime.
    """

    @toolkit.tool('tag_list', requires=(Resource.WORKSPACE, Action.READ), read_only=True)
    async def tag_list(vault_id: VaultId) -> List[Dict[str, Any]]:
        """
        The vault's tags by name, with how many objects carry each.

        Returns:
            [Tag {id, vault_id, name, color, count, created_at, updated_at}].
        """

        async with toolkit.services() as services:
            return await services.annotations.tags.list(vault_id)

    @toolkit.tool('tag_create', requires=(Resource.WORKSPACE, Action.CREATE))
    async def tag_create(vault_id: VaultId, name: TagName, color: Color = TagColor.GRAY) -> Dict[str, Any]:
        """
        Create a tag in the vault.

        Returns:
            The created tag.
        """

        payload = TagCreate.model_validate({'name': name, 'color': color})

        async with toolkit.services() as services:
            return await services.annotations.tags.create(vault_id, payload)

    @toolkit.tool('tag_update', requires=(Resource.WORKSPACE, Action.UPDATE), idempotent=True)
    async def tag_update(
        vault_id: VaultId,
        tag_id:   TagId,
        name:     Annotated[Optional[str], Field(description='New name.')] = None,
        color:    Annotated[Optional[TagColor], Field(description='New colour.')] = None,
    ) -> Dict[str, Any]:
        """
        Rename or recolour a tag; omitted arguments keep their value.

        Returns:
            The updated tag.
        """

        payload = TagUpdate.model_validate(optional(name=name, color=color))

        async with toolkit.services() as services:
            return await services.annotations.tags.update(vault_id, tag_id, payload)

    @toolkit.tool('tag_delete', requires=(Resource.WORKSPACE, Action.DELETE), destructive=True)
    async def tag_delete(vault_id: VaultId, tag_id: TagId) -> Dict[str, Any]:
        """
        Delete a tag. It leaves every flow, target, finding and saved view that used it.

        Returns:
            {deleted: tag_id}.
        """

        async with toolkit.services() as services:
            await services.annotations.tags.delete(vault_id, tag_id)

        return {'deleted': tag_id}
