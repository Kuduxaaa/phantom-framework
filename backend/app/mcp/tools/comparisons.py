"""
Comparison tools: list, read and save comparisons of two flows.

A comparison holds two flow ids and the options the interface diffs them
with; it never copies bodies. Agents read the flows themselves with
flow_get. Titles, notes and paths go through the MCP redaction policy.
Comparisons are recorded with actor `agent`; changing, deleting and the
user's working comparison are left to the interface.
"""

from typing import Annotated, Any, Dict, List, Literal, Optional

from pydantic import Field

from app.core.agents.permissions import Action, Resource
from app.core.comparer.limits import MAX_NOTE_CHARS, MAX_SAVED, MAX_TITLE_CHARS
from app.core.redaction import redact_text
from app.mcp.disclosure import Disclosure
from app.mcp.toolkit import Toolkit
from app.mcp.tools.params import FlowId, VaultId
from app.schemas.comparison import ComparisonCreate, ComparisonOptions, ComparisonRead


ComparisonId = Annotated[int, Field(description='Comparison id within the workspace (from comparison_list).')]


def comparison_result(comparison: ComparisonRead, disclosure: Disclosure) -> Dict[str, Any]:
    """
    A comparison for an agent: title, note and flow paths redacted
    unless the policy reveals them.
    """

    record = comparison.model_dump(mode='json')

    if disclosure.reveal:
        return {**record, **disclosure.marker}

    for field in ('title', 'note'):
        if record.get(field):
            record[field] = redact_text(record[field])

    for name in ('left', 'right'):
        if record.get(name):
            record[name]['path'] = redact_text(record[name]['path'])

    return {**record, **disclosure.marker}


def register(toolkit: Toolkit) -> None:
    """
    Register the comparison tools.

    Args:
        toolkit: Tool registry bound to the runtime.
    """

    @toolkit.tool('comparison_list', requires=(Resource.WORKSPACE, Action.READ), read_only=True)
    async def comparison_list(
        vault_id: VaultId,
        limit:    Annotated[int, Field(ge=1, le=MAX_SAVED, description='Most comparisons returned.')] = 100,
    ) -> Dict[str, Any]:
        """
        The vault's saved comparisons, pinned first, then most recently changed.

        Returns:
            {comparisons: [{id, title, pinned, left, right, options, note,
            actor, ...}], redacted}. `left` / `right` summarise each flow
            (method, host, path, status, sizes); `missing` is true when it
            was deleted from history.
        """

        disclosure = await toolkit.disclosure()

        async with toolkit.services() as services:
            items: List[ComparisonRead] = await services.comparer.list(vault_id, limit)

        return {'comparisons': [comparison_result(item, disclosure) for item in items], **disclosure.marker}

    @toolkit.tool('comparison_get', requires=(Resource.WORKSPACE, Action.READ), read_only=True)
    async def comparison_get(vault_id: VaultId, comparison_id: ComparisonId) -> Dict[str, Any]:
        """
        One comparison: its two flows (summaries, no bodies) and how they are compared.

        Read the exchanges with flow_get using left_flow_id and right_flow_id.

        Returns:
            The comparison (redacted by policy).
        """

        disclosure = await toolkit.disclosure()

        async with toolkit.services() as services:
            item = await services.comparer.get(vault_id, comparison_id)

        return comparison_result(item, disclosure)

    @toolkit.tool('comparison_create', requires=(Resource.WORKSPACE, Action.CREATE))
    async def comparison_create(
        vault_id:      VaultId,
        left_flow_id:  Annotated[FlowId, Field(description='Flow shown as A (from flow_list).')],
        right_flow_id: Annotated[FlowId, Field(description='Flow shown as B (from flow_list).')],
        title:         Annotated[Optional[str], Field(description='Title; default "Flow A vs flow B".', max_length=MAX_TITLE_CHARS)] = None,
        note:          Annotated[Optional[str], Field(description='Why these two are compared.', max_length=MAX_NOTE_CHARS)] = None,
        part:          Annotated[Literal['request', 'response'], Field(description='Compare the requests or the responses.')] = 'response',
    ) -> Dict[str, Any]:
        """
        Save a comparison of two flows of the vault for the user to open in the Comparer.

        Fails with "not_found" when a flow is not in the vault's history
        and "invalid_value" when the vault keeps 500 comparisons.

        Returns:
            The comparison (redacted by policy).
        """

        disclosure = await toolkit.disclosure()

        payload = ComparisonCreate(
            title         = title or f'Flow {left_flow_id} vs flow {right_flow_id}',
            left_flow_id  = left_flow_id,
            right_flow_id = right_flow_id,
            options       = ComparisonOptions(part=part),
            note          = note,
        )

        async with toolkit.services() as services:
            item = await services.comparer.create(vault_id, payload)

        return comparison_result(item, disclosure)
