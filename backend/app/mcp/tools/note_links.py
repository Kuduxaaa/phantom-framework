"""
Read-only note tools around notes: the notes that reference an object,
the reference graph, the folder tree and the built-in templates.
"""

from typing import Annotated, Any, Dict

from pydantic import Field

from app.core.agents.permissions import Action, Resource
from app.core.notes.links import LinkKind
from app.mcp.toolkit import Toolkit
from app.mcp.tools.params import VaultId


Kind = Annotated[LinkKind, Field(description='Object kind: flow, target, finding, scan, asset, note, payloads, attack, repeater, comparison or file.')]


def register(toolkit: Toolkit) -> None:
    """
    Register the note reference and catalogue tools.

    Args:
        toolkit: Tool registry bound to the runtime.
    """

    @toolkit.tool('note_backlinks', requires=(Resource.NOTES, Action.READ), read_only=True)
    async def note_backlinks(
        vault_id:  VaultId,
        kind:      Kind,
        object_id: Annotated[int, Field(ge=0, description='Id of the object within the workspace.')],
    ) -> Dict[str, Any]:
        """
        The notes that reference one object with [[kind:id]], most recently changed first; works for objects that are gone too.

        Returns:
            {object: {kind, id, label, exists}, notes: [note summaries], redacted}.
        """

        disclosure = await toolkit.disclosure()

        async with toolkit.services() as services:
            result = await services.notes.links.backlinks(vault_id, kind, object_id)

        return {**disclosure.notes(result), **disclosure.marker}

    @toolkit.tool('note_graph', requires=(Resource.NOTES, Action.READ), read_only=True)
    async def note_graph(
        vault_id: VaultId,
        archived: Annotated[bool, Field(description='Include archived notes.')] = False,
    ) -> Dict[str, Any]:
        """
        The vault's notes, the objects they reference and every reference, as a graph (up to 5,000 edges).

        Returns:
            {nodes: [{key, kind, id, label, exists}], edges: [{source, target}], truncated, redacted}.
        """

        disclosure = await toolkit.disclosure()

        async with toolkit.services() as services:
            result = await services.notes.links.graph(vault_id, archived)

        return {**disclosure.notes(result), **disclosure.marker}

    @toolkit.tool('note_folder_list', requires=(Resource.NOTES, Action.READ), read_only=True)
    async def note_folder_list(vault_id: VaultId) -> Dict[str, Any]:
        """
        The vault's note folders with parent_id (to build the tree) and the active notes each holds directly.

        Returns:
            {folders: [{id, parent_id, name, note_count, ...}]}.
        """

        async with toolkit.services() as services:
            folders = await services.notes.folders.list(vault_id)

        return {'folders': folders}

    @toolkit.tool('note_templates', requires=(Resource.NOTES, Action.READ), read_only=True)
    async def note_templates(vault_id: VaultId) -> Dict[str, Any]:
        """
        The built-in research templates a note can start from (pass the name as note_create template).

        Returns:
            {templates: [{name, title, description, body}]}.
        """

        async with toolkit.services() as services:
            await services.notes.notes.vault(vault_id)

            templates = services.notes.notes.templates()

        return {'templates': templates}
