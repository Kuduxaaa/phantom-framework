"""
Payload collection tools: list, read, create, rename, duplicate, archive
and delete reusable payload lists.

A call works in one scope: a vault (its own collections plus the global
library) or, without vault_id, the global library alone. Collections an
agent creates record `actor: agent`. Collection metadata carries no
captured data; item values are read through payload_items_list.
"""

from typing import Annotated, Any, Dict, List, Literal, Optional

from pydantic import Field

from app.core.agents.permissions import Action, Resource
from app.core.payloads.limits import MAX_CATEGORY_LENGTH, MAX_TAG_LENGTH, SUGGESTED_CATEGORIES
from app.mcp.toolkit import Toolkit
from app.mcp.tools.payload_params import CollectionId, ScopeVaultId, optional
from app.repositories import CollectionFilter
from app.schemas.payloads import CollectionCreate, CollectionDuplicate, CollectionUpdate


Category = Annotated[Optional[str], Field(description=f'Short category; suggested: {", ".join(SUGGESTED_CATEGORIES)}.')]

TagList = Annotated[Optional[List[str]], Field(description='Tags (lower-case letters, digits, . _ : / + -).')]


def register(toolkit: Toolkit) -> None:
    """
    Register the payload collection tools.

    Args:
        toolkit: Tool registry bound to the runtime.
    """

    @toolkit.tool('payload_collection_list', requires=(Resource.PAYLOADS, Action.READ), read_only=True)
    async def payload_collection_list(
        vault_id:   ScopeVaultId = None,
        visibility: Annotated[Literal['all', 'vault', 'global'], Field(description='In a workspace: all, only its own, or only global.')] = 'all',
        search:     Annotated[Optional[str], Field(description='Name or description substring.', max_length=255)] = None,
        category:   Annotated[Optional[str], Field(description='Exact category.', max_length=MAX_CATEGORY_LENGTH)] = None,
        tag:        Annotated[Optional[str], Field(description='Only collections with this tag.', max_length=MAX_TAG_LENGTH)] = None,
        archived:   Annotated[Literal['exclude', 'include', 'only'], Field(description='Archived collections.')] = 'exclude',
    ) -> List[Dict[str, Any]]:
        """
        List the payload collections reachable in a scope, the vault's own first.

        Returns:
            [Collection {id, uid, vault_id, scope, name, description, category,
            tags, origin, actor, item_count, total_bytes, archived, created_at,
            updated_at}].
        """

        criteria = CollectionFilter(visibility=visibility, search=search, category=category, tag=tag, archived=archived)

        async with toolkit.services() as services:
            scope = await services.payloads.scope(vault_id)

            return await services.payloads.collections.list(scope, criteria)

    @toolkit.tool('payload_collection_get', requires=(Resource.PAYLOADS, Action.READ), read_only=True)
    async def payload_collection_get(collection_id: CollectionId, vault_id: ScopeVaultId = None) -> Dict[str, Any]:
        """
        Get one payload collection's metadata and counts.

        Returns:
            Collection.
        """

        async with toolkit.services() as services:
            scope = await services.payloads.scope(vault_id)

            return await services.payloads.collections.read(scope, collection_id)

    @toolkit.tool('payload_categories', requires=(Resource.PAYLOADS, Action.READ), read_only=True)
    async def payload_categories(vault_id: ScopeVaultId = None) -> Dict[str, Any]:
        """
        Suggested collection categories and the ones in use. Any short text is accepted.

        Returns:
            {suggested: [str], in_use: [str]}.
        """

        async with toolkit.services() as services:
            scope = await services.payloads.scope(vault_id)

            return await services.payloads.collections.categories(scope)

    @toolkit.tool('payload_collection_create', requires=(Resource.PAYLOADS, Action.CREATE))
    async def payload_collection_create(
        name:        Annotated[str, Field(description='Name, unique per owner (case-insensitive).')],
        vault_id:    ScopeVaultId = None,
        description: Annotated[Optional[str], Field(description='What the list is for.')] = None,
        category:    Category = None,
        tags:        TagList = None,
    ) -> Dict[str, Any]:
        """
        Create an empty payload collection, owned by the vault or, without vault_id, global.

        Add values with payload_items_append or payload_import.

        Returns:
            The created collection.
        """

        payload = CollectionCreate.model_validate(optional(name=name, description=description, category=category, tags=tags))

        async with toolkit.services() as services:
            scope = await services.payloads.scope(vault_id)

            return await services.payloads.collections.create(scope, payload)

    @toolkit.tool('payload_collection_update', requires=(Resource.PAYLOADS, Action.UPDATE), idempotent=True)
    async def payload_collection_update(
        collection_id: CollectionId,
        vault_id:      ScopeVaultId = None,
        name:          Annotated[Optional[str], Field(description='New name.')] = None,
        description:   Annotated[Optional[str], Field(description='New description.')] = None,
        category:      Category = None,
        tags:          Annotated[Optional[List[str]], Field(description='Replaces the tag list as a whole.')] = None,
    ) -> Dict[str, Any]:
        """
        Rename, describe, categorise or tag a collection; omitted arguments keep their value.

        Returns:
            The updated collection.
        """

        payload = CollectionUpdate.model_validate(optional(name=name, description=description, category=category, tags=tags))

        async with toolkit.services() as services:
            scope = await services.payloads.scope(vault_id)

            return await services.payloads.collections.update(scope, collection_id, payload)

    @toolkit.tool('payload_collection_duplicate', requires=(Resource.PAYLOADS, Action.CREATE))
    async def payload_collection_duplicate(
        collection_id: CollectionId,
        vault_id:      ScopeVaultId = None,
        name:          Annotated[Optional[str], Field(description='Name of the copy; default "<name> (copy)".')] = None,
        target:        Annotated[Literal['same', 'vault', 'global'], Field(description=(
            'Owner of the copy: as the original, the workspace of vault_id, or the global library.'
        ))] = 'same',
    ) -> Dict[str, Any]:
        """
        Copy a collection with all of its items, in order and with their provenance.

        Returns:
            The new collection.
        """

        payload = CollectionDuplicate.model_validate(optional(name=name, target=target))

        async with toolkit.services() as services:
            scope = await services.payloads.scope(vault_id)

            return await services.payloads.collections.duplicate(scope, collection_id, payload)

    @toolkit.tool('payload_collection_archive', requires=(Resource.PAYLOADS, Action.UPDATE), idempotent=True)
    async def payload_collection_archive(
        collection_id: CollectionId,
        vault_id:      ScopeVaultId = None,
        archived:      Annotated[bool, Field(description='true to archive, false to restore.')] = True,
    ) -> Dict[str, Any]:
        """
        Archive a collection (kept, read-only, hidden from default listings) or restore it.

        Returns:
            The collection.
        """

        async with toolkit.services() as services:
            scope = await services.payloads.scope(vault_id)

            return await services.payloads.collections.set_archived(scope, collection_id, archived)

    @toolkit.tool('payload_collection_delete', requires=(Resource.PAYLOADS, Action.DELETE), destructive=True)
    async def payload_collection_delete(collection_id: CollectionId, vault_id: ScopeVaultId = None) -> Dict[str, Any]:
        """
        Delete a collection and all of its items.

        Returns:
            {deleted: collection_id}.
        """

        async with toolkit.services() as services:
            scope = await services.payloads.scope(vault_id)

            await services.payloads.collections.delete(scope, collection_id)

        return {'deleted': collection_id}
