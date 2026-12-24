"""
Saved view tools: list, save, change and delete named filters.

A history view's query is `{"v": 1, methods, status_classes, hosts,
in_scope, search, tag_ids, bookmarked}`; flow_list evaluates it with
`view_id`.
"""

from typing import Annotated, Any, Dict, List, Optional

from pydantic import Field

from app.core.agents.permissions import Action, Resource
from app.mcp.toolkit import Toolkit
from app.mcp.tools.annotation_params import ViewId
from app.mcp.tools.params import VaultId
from app.mcp.tools.payload_params import optional
from app.models import ViewModule
from app.schemas.annotations import ViewCreate, ViewUpdate


Module = Annotated[ViewModule, Field(description='Module of the view; "history" for HTTP history.')]

Query = Annotated[Dict[str, Any], Field(description=(
    'Versioned filter. History v1: {"v": 1, "methods": ["POST"], "status_classes": [4, 5], "hosts": ["api.example.com"], '
    '"in_scope": true, "search": "login", "tag_ids": [3], "bookmarked": true}; every field but v is optional.'
))]

Columns = Annotated[Optional[Any], Field(description='Optional table layout for the interface, stored as given (up to 16 KiB).')]


def register(toolkit: Toolkit) -> None:
    """
    Register the saved view tools.

    Args:
        toolkit: Tool registry bound to the runtime.
    """

    @toolkit.tool('view_list', requires=(Resource.WORKSPACE, Action.READ), read_only=True)
    async def view_list(
        vault_id: VaultId,
        module:   Annotated[Optional[ViewModule], Field(description='Only views of this module.')] = None,
    ) -> List[Dict[str, Any]]:
        """
        The vault's saved views, pinned first, then by name.

        Returns:
            [View {id, vault_id, module, name, query, columns, pinned, created_at, updated_at}].
        """

        async with toolkit.services() as services:
            return await services.annotations.views.list(vault_id, module)

    @toolkit.tool('view_create', requires=(Resource.WORKSPACE, Action.CREATE))
    async def view_create(
        vault_id: VaultId,
        name:     Annotated[str, Field(description='Name, up to 64 characters, unique per workspace and module.')],
        query:    Query,
        module:   Module = ViewModule.HISTORY,
        columns:  Columns = None,
        pinned:   Annotated[bool, Field(description='Show in the sidebar.')] = False,
    ) -> Dict[str, Any]:
        """
        Save a named filter. Its query is validated; an unknown version is refused.

        Returns:
            The saved view.
        """

        payload = ViewCreate.model_validate({'module': module, 'name': name, 'query': query, 'columns': columns, 'pinned': pinned})

        async with toolkit.services() as services:
            return await services.annotations.views.create(vault_id, payload)

    @toolkit.tool('view_update', requires=(Resource.WORKSPACE, Action.UPDATE), idempotent=True)
    async def view_update(
        vault_id: VaultId,
        view_id:  ViewId,
        name:     Annotated[Optional[str], Field(description='New name.')] = None,
        query:    Annotated[Optional[Dict[str, Any]], Field(description='New query (replaces the old one).')] = None,
        columns:  Columns = None,
        pinned:   Annotated[Optional[bool], Field(description='Pin (true) or unpin (false).')] = None,
    ) -> Dict[str, Any]:
        """
        Rename, re-query, re-layout or (un)pin a view; omitted arguments keep their value.

        Returns:
            The updated view.
        """

        payload = ViewUpdate.model_validate(optional(name=name, query=query, columns=columns, pinned=pinned))

        async with toolkit.services() as services:
            return await services.annotations.views.update(vault_id, view_id, payload)

    @toolkit.tool('view_delete', requires=(Resource.WORKSPACE, Action.DELETE), destructive=True)
    async def view_delete(vault_id: VaultId, view_id: ViewId) -> Dict[str, Any]:
        """
        Delete a saved view.

        Returns:
            {deleted: view_id}.
        """

        async with toolkit.services() as services:
            await services.annotations.views.delete(vault_id, view_id)

        return {'deleted': view_id}
