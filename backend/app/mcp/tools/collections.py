"""
Request collection tools (`docs/guides/collections.md`). Agents read
collections and add definitions to them; requests are sent through a
Repeater tab, where scope and the engagement rules apply.
"""

from typing import Annotated, Any, Dict, Optional

from pydantic import Field

from app.core.agents.permissions import Action, Resource
from app.core.redaction import redact_text
from app.mcp.toolkit import Toolkit
from app.mcp.tools.note_params import refuse_masked_text
from app.schemas.collections import CollectionCreate, ItemInput


def register(toolkit: Toolkit) -> None:
    """
    Register the collection tools.

    Args:
        toolkit: Tool registry bound to the runtime.
    """

    @toolkit.tool('collection_list', requires=(Resource.HTTP_EVIDENCE, Action.READ), read_only=True)
    async def collection_list() -> Dict[str, Any]:
        """
        The workspace's request collections with their request counts.

        Returns:
            {collections: [{id, name, description, item_count}]}.
        """

        async with toolkit.services() as services:
            rows = await services.collections.list()

        return {'collections': [row.model_dump(mode='json') for row in rows]}

    @toolkit.tool('collection_get', requires=(Resource.HTTP_EVIDENCE, Action.READ), read_only=True)
    async def collection_get(collection_id: Annotated[int, Field(ge=1)]) -> Dict[str, Any]:
        """
        A collection with its request definitions in order (raw request, scheme, host, port, settings, note). Open one with repeater_tab_create to send it.

        Returns:
            {id, name, description, item_count, items, redacted}; credentials
            in raw requests are masked unless the policy reveals them.
        """

        disclosure = await toolkit.disclosure()

        async with toolkit.services() as services:
            detail = (await services.collections.get(collection_id)).model_dump(mode='json')

        if not disclosure.reveal:
            for item in detail['items']:
                item['raw'] = redact_text(item['raw'])
                item['note'] = redact_text(item['note']) if item['note'] else item['note']

        return {**detail, **disclosure.marker}

    @toolkit.tool('collection_create', requires=(Resource.HTTP_EVIDENCE, Action.UPDATE))
    async def collection_create(
        name:        Annotated[str, Field(min_length=1, max_length=120)],
        description: Annotated[Optional[str], Field(max_length=500)] = None,
    ) -> Dict[str, Any]:
        """
        Create a request collection.

        Returns:
            The collection as collection_list lists it.
        """

        async with toolkit.services() as services:
            return (await services.collections.create(CollectionCreate(name=name, description=description))).model_dump(mode='json')

    @toolkit.tool('collection_add', requires=(Resource.HTTP_EVIDENCE, Action.UPDATE))
    async def collection_add(
        collection_id: Annotated[int, Field(ge=1)],
        name:          Annotated[str, Field(min_length=1, max_length=255)],
        raw:           Annotated[str, Field(max_length=10_000_000, description='The request as text: request line, headers, blank line, body.')],
        scheme:        Annotated[str, Field(pattern='^https?$')] = 'https',
        host:          Annotated[Optional[str], Field(max_length=255)] = None,
        port:          Annotated[Optional[int], Field(ge=1, le=65535)] = None,
        note:          Annotated[Optional[str], Field(max_length=4000)] = None,
    ) -> Dict[str, Any]:
        """
        Add a request definition to a collection. Recorded with actor "agent". Nothing is sent.

        Returns:
            The definition.
        """

        refuse_masked_text(raw=raw, note=note)

        payload = ItemInput(name=name, raw=raw, scheme=scheme, host=host, port=port, note=note)

        async with toolkit.services() as services:
            return (await services.collections.add_item(collection_id, payload)).model_dump(mode='json')

    @toolkit.tool('collection_import_openapi', requires=(Resource.HTTP_EVIDENCE, Action.UPDATE))
    async def collection_import_openapi(
        name:        Annotated[str, Field(min_length=1, max_length=120)],
        content:     Annotated[str, Field(max_length=10_000_000, description='An OpenAPI 3 or Swagger 2 description, JSON or YAML.')],
        description: Annotated[Optional[str], Field(max_length=500)] = None,
        base_url:    Annotated[Optional[str], Field(max_length=2048, description='The API\'s base URL, when the description has none absolute.')] = None,
        dry_run:     bool = False,
    ) -> Dict[str, Any]:
        """
        Create a collection from an OpenAPI or Swagger description: one
        request definition per operation, nothing sent. dry_run=true only
        counts the operations and previews their names.

        Returns:
            {dry_run, operations, preview, collection}; collection is the
            collection_get shape, absent on a dry run.
        """

        async with toolkit.services() as services:
            return (await services.collections.import_openapi(name, description, content, base_url, dry_run)).model_dump(mode='json')

    @toolkit.tool('collection_import_postman', requires=(Resource.HTTP_EVIDENCE, Action.UPDATE))
    async def collection_import_postman(
        name:        Annotated[str, Field(min_length=1, max_length=120)],
        content:     Annotated[str, Field(max_length=10_000_000, description='A Postman collection export, v2.x JSON.')],
        description: Annotated[Optional[str], Field(max_length=500)] = None,
        dry_run:     bool = False,
    ) -> Dict[str, Any]:
        """
        Create a collection from a Postman collection export: one
        request definition per request item, folders read recursively,
        nothing sent. dry_run=true only counts the requests and previews
        their names.

        Returns:
            {dry_run, requests, preview, collection}; collection is the
            collection_get shape, absent on a dry run.
        """

        async with toolkit.services() as services:
            return (await services.collections.import_postman(name, description, content, dry_run)).model_dump(mode='json')

    @toolkit.tool('collection_import_graphql', requires=(Resource.HTTP_EVIDENCE, Action.UPDATE))
    async def collection_import_graphql(
        name:        Annotated[str, Field(min_length=1, max_length=120)],
        content:     Annotated[str, Field(max_length=10_000_000, description='A GraphQL introspection result, JSON.')],
        base_url:    Annotated[str, Field(max_length=2048, description="The GraphQL endpoint; an introspection result never carries its own.")],
        description: Annotated[Optional[str], Field(max_length=500)] = None,
        dry_run:     bool = False,
    ) -> Dict[str, Any]:
        """
        Create a collection from a GraphQL introspection result: one
        request definition per query or mutation root field with a
        usable selection, nothing sent. dry_run=true only counts the
        operations and previews their names.

        Returns:
            {dry_run, operations, preview, collection}; collection is
            the collection_get shape, absent on a dry run.
        """

        async with toolkit.services() as services:
            return (await services.collections.import_graphql(name, description, content, base_url, dry_run)).model_dump(mode='json')
