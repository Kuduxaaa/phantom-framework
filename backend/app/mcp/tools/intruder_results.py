"""
Intruder result tools: page through an attack's results and read one.

Payloads, URLs, errors, headers and bodies pass through the MCP
redaction policy; a payload lifted from captured traffic is masked
whole. Bodies are redacted before they are clipped.
"""

from typing import Annotated, Any, Dict, List, Optional

from pydantic import Field

from app.core.agents.permissions import Action, Resource
from app.core.intruder.limits import MCP_PAGE_MAX, SEARCH_MAX
from app.mcp.disclosure import RevealSecrets
from app.mcp.toolkit import Toolkit
from app.mcp.tools.flow_views import BODY_CHARS
from app.mcp.tools.intruder import AttackId
from app.mcp.tools.intruder_views import detail_result, row_result
from app.mcp.tools.params import BodyChars, VaultId
from app.repositories import ResultFilter
from app.schemas.intruder import ResultSort, SortOrder


def register(toolkit: Toolkit) -> None:
    """
    Register the result tools.

    Args:
        toolkit: Tool registry bound to the runtime.
    """

    @toolkit.tool('attack_results', requires=(Resource.TESTING, Action.READ), read_only=True)
    async def attack_results(
        vault_id:       VaultId,
        attack_id:      AttackId,
        after:          Annotated[Optional[str], Field(description='Cursor: next_cursor of the previous page.', max_length=64)] = None,
        sort:           Annotated[ResultSort, Field(description='index, status, length (response body bytes), time, or distance (how far the response is from the baseline).')] = 'index',
        order:          Annotated[SortOrder, Field(description='asc or desc.')] = 'asc',
        limit:          Annotated[int, Field(ge=1, le=MCP_PAGE_MAX, description='Page size.')] = 50,
        status:         Annotated[Optional[List[int]], Field(description='Any of these status codes (0 = no response).', max_length=50)] = None,
        matched:        Annotated[Optional[bool], Field(description='Only results that matched a matcher (true) or not (false).')] = None,
        error:          Annotated[Optional[bool], Field(description='Only results with (true) or without (false) an error.')] = None,
        search:         Annotated[Optional[str], Field(description='Case-insensitive substring of the payloads.', max_length=SEARCH_MAX)] = None,
        reveal_secrets: RevealSecrets = None,
    ) -> Dict[str, Any]:
        """
        Page through an attack's results, live while it runs.

        Each row has the request index, the payload of each position, method,
        URL, status_code (null without a response), length (response body
        bytes), duration_ms, the ids of the matchers that matched, error
        (network failure, or why a request was refused and not sent), sent
        and attempts. Pass next_cursor back as after.

        `original` is the baseline row (the template with its base values,
        sent first), null when the attack has none; compare rows against it.

        Returns:
            {attack_id, items, original, next_cursor, redacted}.
        """

        disclosure = await toolkit.disclosure(reveal_secrets)

        criteria = ResultFilter(
            sort     = sort,
            order    = order,
            limit    = limit,
            statuses = status or [],
            matched  = matched,
            error    = error,
            search   = search,
        )

        async with toolkit.services() as services:
            page = await services.intruder.results.page(vault_id, attack_id, criteria, after)

        return {
            'attack_id':   page.attack_id,
            'items':       [row_result(item.model_dump(mode='json'), disclosure) for item in page.items],
            'original':    row_result(page.original.model_dump(mode='json'), disclosure) if page.original is not None else None,
            'next_cursor': page.next_cursor,
            **disclosure.marker,
        }

    @toolkit.tool('attack_result_get', requires=(Resource.TESTING, Action.READ), read_only=True)
    async def attack_result_get(
        vault_id:       VaultId,
        attack_id:      AttackId,
        index:          Annotated[int, Field(ge=0, description='Request index (from attack_results).')],
        max_body_chars: BodyChars = BODY_CHARS,
        reveal_secrets: RevealSecrets = None,
    ) -> Dict[str, Any]:
        """
        One result with the request that was sent and the response received.

        Bodies are UTF-8 text or base64 (`encoding`), cut to max_body_chars
        (`clipped`); `truncated` means the capture body limit kept only the
        start.

        Returns:
            The row like attack_results plus request_headers, request_body,
            response_headers, response_body, mime_type, redacted.
        """

        disclosure = await toolkit.disclosure(reveal_secrets)

        async with toolkit.services() as services:
            detail = await services.intruder.results.detail(vault_id, attack_id, index)

        return detail_result(detail, disclosure, max_body_chars)
