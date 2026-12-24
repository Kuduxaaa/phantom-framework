"""
Asset tools: list, search, read and propose assets.

Agents read the inventory and propose assets (`asset_create`), which
land in the review queue as `discovered` with actor `agent`. Reviewing
(accept / ignore), custom fields and deletion are user decisions and are
not exposed. Notes and tags go through `annotation_set` with kind
`asset`. Values, keys and details are redacted by the MCP policy.
"""

from typing import Annotated, Any, Dict, Optional

from pydantic import Field

from app.core.agents.permissions import Action, Resource
from app.core.assets.limits import MAX_PAGE, MAX_VALUE_CHARS
from app.mcp.toolkit import Toolkit
from app.mcp.tools.asset_params import AssetId, Reviews, Scopes, TypeName, Types, asset_result, criteria
from app.schemas.assets import AssetCreate


def register(toolkit: Toolkit) -> None:
    """
    Register the asset inventory tools.

    Args:
        toolkit: Tool registry bound to the runtime.
    """

    @toolkit.tool('asset_list', requires=(Resource.WORKSPACE, Action.READ), read_only=True)
    async def asset_list(
        types:        Types = None,
        reviews:      Reviews = None,
        scopes:       Scopes = None,
        has_findings: Annotated[Optional[bool], Field(description='Only assets with (true) or without (false) findings.')] = None,
        limit:        Annotated[int, Field(ge=1, le=MAX_PAGE, description='Most assets returned.')] = 100,
        cursor:       Annotated[Optional[str], Field(description='next_cursor of the previous page.', max_length=512)] = None,
    ) -> Dict[str, Any]:
        """
        The workspace's asset inventory, most recently seen first.

        Scope is computed from the workspace's scope rules; review is the user's decision.
        Being in the inventory never means permission to test: check scope and review.

        Returns:
            {items: [{id, type, value, host, review, scope, confidence, observation_count,
            first_seen_at, last_seen_at, sources, attributes, finding_count, ...}], total,
            next_cursor, redacted}.
        """

        disclosure = await toolkit.disclosure()

        async with toolkit.services() as services:
            page = await services.assets.inventory.list(criteria(types, reviews, scopes, None, has_findings), 'last_seen', cursor, limit)

        items = [asset_result(item.model_dump(mode='json'), disclosure) for item in page.items]

        return {'items': items, 'total': page.total, 'next_cursor': page.next_cursor, **disclosure.marker}

    @toolkit.tool('asset_search', requires=(Resource.WORKSPACE, Action.READ), read_only=True)
    async def asset_search(
        query:    Annotated[str, Field(min_length=1, max_length=255, description='Text in the asset value or key, e.g. a host or path.')],
        types:    Types = None,
        limit:    Annotated[int, Field(ge=1, le=MAX_PAGE, description='Most assets returned.')] = 50,
    ) -> Dict[str, Any]:
        """
        Find assets whose value or key contains some text (case-insensitive), ordered by value.

        Returns:
            {items: [...], total, redacted}.
        """

        disclosure = await toolkit.disclosure()

        async with toolkit.services() as services:
            page = await services.assets.inventory.list(criteria(types, None, None, query), 'value', None, limit)

        return {'items': [asset_result(item.model_dump(mode='json'), disclosure) for item in page.items], 'total': page.total, **disclosure.marker}

    @toolkit.tool('asset_get', requires=(Resource.WORKSPACE, Action.READ), read_only=True)
    async def asset_get(asset_id: AssetId) -> Dict[str, Any]:
        """
        One asset: attributes, latest observations (with whether their flow, finding or
        target still exists), relations to other assets, findings and targets, history,
        and how many findings, flows and notes reference it.

        Returns:
            The asset (redacted by policy).
        """

        disclosure = await toolkit.disclosure()

        async with toolkit.services() as services:
            item = await services.assets.inventory.get(asset_id)

        return asset_result(item.model_dump(mode='json'), disclosure)

    @toolkit.tool('asset_create', requires=(Resource.WORKSPACE, Action.CREATE))
    async def asset_create(
        type:     Annotated[TypeName, Field(description='Asset type; host types are decided by the host itself.')],
        value:    Annotated[str, Field(min_length=1, max_length=MAX_VALUE_CHARS, description='Host, URL, host:port, "METHOD URL", technology name...')],
        method:   Annotated[Optional[str], Field(description='HTTP method of an endpoint (default GET).', max_length=16)] = None,
        title:    Annotated[Optional[str], Field(description='Title of an API.', max_length=200)] = None,
    ) -> Dict[str, Any]:
        """
        Propose an asset for the user to review. It is stored as `discovered` with actor
        `agent` (an existing asset only gains an agent observation and keeps its review).
        Proposing never starts testing and never changes scope.

        Fails with "invalid_value" when the value does not describe the type.

        Returns:
            The asset (redacted by policy).
        """

        disclosure = await toolkit.disclosure()
        payload = AssetCreate(type=type, value=value, method=method, title=title)

        async with toolkit.services() as services:
            item = await services.assets.inventory.create(payload)

        return asset_result(item.model_dump(mode='json'), disclosure)
