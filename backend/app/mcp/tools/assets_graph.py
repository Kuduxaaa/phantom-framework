"""
Asset graph, sync and import preview tools.

The graph is read from stored relations only: no tool here sends
traffic. `asset_sync` derives new assets from research data already in
the workspace (flows, targets, scans, findings); rebuilding is left to the
user. Imports can only be previewed by agents (`dry_run`).
"""

from typing import Annotated, Any, Dict, Literal, Optional

from pydantic import Field

from app.core.agents.permissions import Action, Resource
from app.core.assets.limits import DEFAULT_GRAPH_NODES, MAX_GRAPH_DEPTH, MAX_GRAPH_NODES, MAX_IMPORT_BYTES
from app.core.redaction import redact_data, redact_text
from app.mcp.toolkit import Toolkit
from app.mcp.tools.asset_params import Reviews, Scopes, Types, criteria
from app.schemas.assets import ImportRequest


def register(toolkit: Toolkit) -> None:
    """
    Register the asset graph, sync and import preview tools.

    Args:
        toolkit: Tool registry bound to the runtime.
    """

    @toolkit.tool('asset_graph', requires=(Resource.WORKSPACE, Action.READ), read_only=True)
    async def asset_graph(
        focus:            Annotated[Optional[int], Field(description='Asset id to centre on; omit for the filtered inventory.')] = None,
        depth:            Annotated[int, Field(ge=1, le=MAX_GRAPH_DEPTH, description='Hops from the focus asset.')] = 1,
        types:            Types = None,
        reviews:          Reviews = None,
        scopes:           Scopes = None,
        limit:            Annotated[int, Field(ge=1, le=MAX_GRAPH_NODES, description='Most nodes.')] = DEFAULT_GRAPH_NODES,
        include_findings: Annotated[bool, Field(description='Add findings linked to the assets as nodes.')] = True,
    ) -> Dict[str, Any]:
        """
        Nodes and typed, directed edges of the attack surface (contains, resolves_to, serves,
        exposes, uses, describes, affected_by, belongs_to) with provenance and confidence.
        Read from stored data only; expanding a node never sends a request.

        Returns:
            {focus, depth, nodes: [{id, kind, label, type, level, group, ...}], edges:
            [{id, source, target, relation, origin, sources, confidence, ...}], groups,
            truncated, redacted}.
        """

        disclosure = await toolkit.disclosure()

        async with toolkit.services() as services:
            graph = await services.assets.graph.graph(criteria(types, reviews, scopes), focus, depth, limit, include_findings)

        record = graph.model_dump(mode='json')

        if not disclosure.reveal:
            for node in record['nodes']:
                node['label'] = redact_text(node['label'])

            for edge in record['edges']:
                edge['details'] = redact_data(edge['details'])

        return {**record, **disclosure.marker}

    @toolkit.tool('asset_sync', requires=(Resource.WORKSPACE, Action.UPDATE), idempotent=True)
    async def asset_sync() -> Dict[str, Any]:
        """
        Add what the workspace's stored research data shows to the inventory: hosts, services,
        endpoints and technologies of captured flows past the last sync, and the assets of
        targets, scans and findings. New assets are `discovered`. Sends no traffic.

        Returns:
            Counts: {flows_read, pending_flows, created, created_by_type, observed,
            relations_created, ...}. Call again while pending_flows > 0.
        """

        async with toolkit.services() as services:
            result = await services.assets.sync.sync()

        return result.model_dump(mode='json')

    @toolkit.tool('asset_import_preview', requires=(Resource.WORKSPACE, Action.READ), read_only=True)
    async def asset_import_preview(
        format:   Annotated[Literal['csv', 'json', 'openapi'], Field(description='csv (type,value,... header), json (list of {type, value}) or openapi (JSON/YAML).')],
        content:  Annotated[str, Field(min_length=1, max_length=MAX_IMPORT_BYTES, description='The file as text.')],
        base_url: Annotated[Optional[str], Field(description='Absolute API URL when the OpenAPI description has none.', max_length=2048)] = None,
    ) -> Dict[str, Any]:
        """
        Parse an inventory without saving it: rows, valid rows, errors per row, which assets
        already exist and a preview. Applying an import is left to the user.

        Returns:
            {dry_run: true, rows, valid, assets, existing, relations, errors, preview, api, redacted}.
        """

        disclosure = await toolkit.disclosure()
        payload = ImportRequest(format=format, content=content, dry_run=True, base_url=base_url)

        async with toolkit.services() as services:
            result = await services.assets.imports.run(payload)

        record = result.model_dump(mode='json')

        if not disclosure.reveal:
            for row in record['preview']:
                row['value'] = redact_text(row['value'])
                row['key'] = redact_text(row['key'])

        return {**record, **disclosure.marker}
