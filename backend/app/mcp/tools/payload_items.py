"""
Payload item tools: page through, append, edit, delete and normalise the
values of a collection.

Item values pass through the MCP redaction policy. Payloads are stored as
given, so an item lifted from captured traffic may hold a session token:
such items (source "flow") are masked whole, and every other item has
credential formats masked. Items an agent adds record `actor: agent`;
values that still carry a redaction placeholder are refused.
"""

from typing import Annotated, Any, Dict, List, Literal, Optional

from pydantic import BaseModel, Field

from app.core.agents.permissions import Action, Resource
from app.core.payloads.limits import MAX_BATCH_ITEMS, MAX_PAGE_SIZE, MAX_SELECTION_RANGES
from app.mcp.disclosure import RevealSecrets
from app.mcp.toolkit import Toolkit
from app.mcp.tools.payload_params import CollectionId, refuse_masked
from app.schemas.payloads import ItemAppend, ItemBatchEdit, ItemSelection, NormalizeRequest
from app.schemas.payloads.items import SourcePart


class Edit(BaseModel):
    """
    One value change.
    """

    id:    int
    value: str


class Span(BaseModel):
    """
    Items at indexes start (inclusive) to end (exclusive).
    """

    start: int
    end:   int


Ids = Annotated[Optional[List[int]], Field(description='Item ids.', max_length=MAX_BATCH_ITEMS)]

Ranges = Annotated[Optional[List[Span]], Field(description='Index ranges in the current order.', max_length=MAX_SELECTION_RANGES)]


def selection(ids: Optional[List[int]], ranges: Optional[List[Span]], every: bool) -> ItemSelection:
    """
    Build a selection from tool arguments.
    """

    return ItemSelection.model_validate({
        'ids':    ids or [],
        'ranges': [span.model_dump() for span in ranges or []],
        'all':    every,
    })


def register(toolkit: Toolkit) -> None:
    """
    Register the payload item tools.

    Args:
        toolkit: Tool registry bound to the runtime.
    """

    @toolkit.tool('payload_items_list', requires=(Resource.PAYLOADS, Action.READ), read_only=True)
    async def payload_items_list(
        collection_id:  CollectionId,
        cursor:         Annotated[Optional[str], Field(description='next_cursor of the previous page.', max_length=128)] = None,
        limit:          Annotated[int, Field(ge=1, le=MAX_PAGE_SIZE, description='Page size.')] = 200,
        reveal_secrets: RevealSecrets = None,
    ) -> Dict[str, Any]:
        """
        Page through a collection's items in order.

        Pass next_cursor back as cursor; it is null on the last page. `start`
        is the index of the first item.

        Returns:
            {collection_id, item_count, start, items: [Item {id, position, value,
            size, source {kind, ref, flow_id, part}, actor, created_at}],
            next_cursor, redacted}.
        """

        disclosure = await toolkit.disclosure(reveal_secrets)

        async with toolkit.services() as services:
            page = await services.payloads.items.page(collection_id, cursor, limit)

        record = page.model_dump(mode='json')
        record['items'] = disclosure.payload_items(page.items)

        return {**record, **disclosure.marker}

    @toolkit.tool('payload_items_append', requires=(Resource.PAYLOADS, Action.CREATE))
    async def payload_items_append(
        collection_id: CollectionId,
        items:         Annotated[List[str], Field(min_length=1, max_length=MAX_BATCH_ITEMS, description='Values, stored exactly as given.')],
        before_id:     Annotated[Optional[int], Field(description='Insert before this item; default: append at the end.')] = None,
        flow_id:       Annotated[Optional[int], Field(description='The values were taken from this flow (provenance).')] = None,
        part:          Annotated[Optional[SourcePart], Field(description='Part of the flow they were taken from.')] = None,
    ) -> Dict[str, Any]:
        """
        Add values to a collection, recording the agent as their author.

        With flow_id the items record the flow as their source. Masked values from redacted results are refused.

        Returns:
            {affected, collection}.
        """

        refuse_masked(items)

        source = {'kind': 'flow', 'id': flow_id, 'part': part} if flow_id is not None else {'kind': 'manual'}
        payload = ItemAppend.model_validate({'items': items, 'source': source, 'before_id': before_id})

        async with toolkit.services() as services:
            return await services.payloads.items.append(collection_id, payload)

    @toolkit.tool('payload_items_update', requires=(Resource.PAYLOADS, Action.UPDATE), idempotent=True)
    async def payload_items_update(
        collection_id: CollectionId,
        edits:         Annotated[List[Edit], Field(min_length=1, max_length=MAX_BATCH_ITEMS, description='[{id, value}] changes.')],
        ) -> Dict[str, Any]:
        """
        Change item values; all or nothing. Provenance is kept.

        Returns:
            {affected, collection}.
        """

        refuse_masked([edit.value for edit in edits])

        payload = ItemBatchEdit.model_validate({'items': [edit.model_dump() for edit in edits]})

        async with toolkit.services() as services:
            return await services.payloads.items.edit(collection_id, payload)

    @toolkit.tool('payload_items_delete', requires=(Resource.PAYLOADS, Action.DELETE), destructive=True)
    async def payload_items_delete(
        collection_id: CollectionId,
        ids:           Ids = None,
        ranges:        Ranges = None,
        all:           Annotated[bool, Field(description='Delete every item of the collection.')] = False,
    ) -> Dict[str, Any]:
        """
        Delete items by id, by index range, or all of them.

        Returns:
            {affected, collection}.
        """

        chosen = selection(ids, ranges, all)

        async with toolkit.services() as services:
            return await services.payloads.items.delete(collection_id, chosen)

    @toolkit.tool('payload_items_normalize', requires=(Resource.PAYLOADS, Action.UPDATE), destructive=True)
    async def payload_items_normalize(
        collection_id: CollectionId,
        trim:          Annotated[bool, Field(description='Strip surrounding whitespace.')] = False,
        drop_empty:    Annotated[bool, Field(description='Delete empty values.')] = False,
        dedupe:        Annotated[bool, Field(description='Delete repeated values; the first occurrence stays.')] = False,
        scope:         Annotated[Literal['all', 'selection'], Field(description='Whole collection or the ids/ranges.')] = 'all',
        ids:           Ids = None,
        ranges:        Ranges = None,
    ) -> Dict[str, Any]:
        """
        Transform stored values explicitly; the order of what remains is kept.

        Returns:
            {affected, collection}.
        """

        chosen = selection(ids, ranges, False) if scope == 'selection' else None
        payload = NormalizeRequest(selection=chosen, trim=trim, drop_empty=drop_empty, dedupe=dedupe)

        async with toolkit.services() as services:
            return await services.payloads.normalizer.normalize(collection_id, payload)
