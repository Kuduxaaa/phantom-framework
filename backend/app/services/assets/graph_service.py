"""
Graph views of the inventory (`docs/guides/assets.md`, Graph).

Two shapes, both bounded and both read-only: around a focus asset (a
breadth-first walk over stored relations, both directions, up to depth
3), or the assets a filter selects with the edges among them. Findings
and targets joined by an edge are added as their own nodes. Expanding a
node is another read of stored relations; nothing here sends traffic.
"""

from typing import Any, Dict, List, Optional

from app.core.assets.graph import Walk, asset_node, groups, peer_node
from app.core.assets.limits import MAX_GRAPH_DEPTH, MAX_GRAPH_EDGES, MAX_GRAPH_NODES
from app.models import AssetRelation, ResearchAsset
from app.repositories import AssetFilter
from app.schemas.assets import GraphEdge, GraphGroup, GraphNode, GraphRead
from app.services.assets.access import AssetAccess, utc


def matches(asset: ResearchAsset, criteria: AssetFilter) -> bool:
    """
    Whether an asset reached by a walk passes the shown-node filter
    (types, reviews, scopes, active).
    """

    return (
        (not criteria.types or asset.asset_type in criteria.types)
        and (not criteria.reviews or asset.review in criteria.reviews)
        and (not criteria.scopes or asset.scope in criteria.scopes)
        and (criteria.active is None or bool(asset.active) == criteria.active)
    )


def node_row(asset: ResearchAsset, finding_count: int) -> Dict[str, Any]:
    """
    The fields of an asset a graph node shows.
    """

    return {
        'id':            asset.id,
        'type':          asset.asset_type,
        'value':         asset.value[:200],
        'review':        asset.review,
        'scope':         asset.scope,
        'active':        bool(asset.active),
        'confidence':    float(asset.confidence or 0.0),
        'finding_count': finding_count,
        'host':          asset.host,
    }


def edge_read(edge: AssetRelation) -> GraphEdge:
    """
    One edge of a graph view.
    """

    target = f'asset:{edge.target_asset_id}' if edge.target_asset_id else f'{edge.peer_kind}:{edge.peer_id}'

    return GraphEdge(
        id                = f'rel:{edge.id}',
        source            = f'asset:{edge.source_asset_id}',
        target            = target,
        relation          = edge.relation,
        origin            = edge.origin,
        sources           = dict(edge.sources or {}),
        confidence        = float(edge.confidence or 0.0),
        observation_count = int(edge.observation_count or 0),
        first_seen_at     = utc(edge.first_seen_at),
        last_seen_at      = utc(edge.last_seen_at),
        details           = dict(edge.details or {}),
    )


class AssetGraphService(AssetAccess):
    """
    Bounded graph reads.
    """

    async def graph(
        self,
        criteria:         AssetFilter,
        focus:            Optional[int] = None,
        depth:            int = 1,
        limit:            int = 200,
        include_findings: bool = True,
        include_targets:  bool = False,
    ) -> GraphRead:
        """
        A graph around a focus asset, or of the assets a filter selects.

        Raises:
            NotFoundError: The workspace or the focus asset is not found.
        """

        await self.workspace()

        limit = max(1, min(limit, MAX_GRAPH_NODES))
        depth = max(1, min(depth, MAX_GRAPH_DEPTH))
        truncated = False

        if focus is not None:
            await self.owned(focus)

            walk = Walk.start(focus)

            for _level in range(depth):
                edges = await self.relations.touching(walk.frontier, MAX_GRAPH_EDGES)
                walk.step([(edge.source_asset_id, edge.target_asset_id) for edge in edges], limit)

                if not walk.frontier:
                    break

            reached = {row.id: row for row in await self.assets.of_workspace(walk.asset_ids)}
            assets = [reached[asset_id] for asset_id in walk.asset_ids if asset_id in reached and (asset_id == focus or matches(reached[asset_id], criteria))]
            truncated = walk.truncated

        else:
            assets = await self.assets.page(criteria, 'last_seen', None, limit + 1)
            truncated = len(assets) > limit
            assets = assets[:limit]

        return await self.shape(assets, focus, depth if focus is not None else 0, limit, truncated, include_findings, include_targets)

    async def shape(
        self,
        assets:           List[ResearchAsset],
        focus:            Optional[int],
        depth:            int,
        limit:            int,
        truncated:        bool,
        include_findings: bool,
        include_targets:  bool,
    ) -> GraphRead:
        """
        Nodes, the edges among them (and to findings / targets), groups.
        """

        chosen = {asset.id for asset in assets}
        wanted = {'finding'} if include_findings else set()
        wanted |= {'target'} if include_targets else set()
        touching = await self.relations.touching(chosen, MAX_GRAPH_EDGES + 1)
        edges = [edge for edge in touching if edge.source_asset_id in chosen and (edge.target_asset_id in chosen or (edge.target_asset_id is None and edge.peer_kind in wanted))]
        omitted = max(0, len(edges) - MAX_GRAPH_EDGES)
        edges = edges[:MAX_GRAPH_EDGES]

        findings = await self.sources.finding_labels([edge.peer_id for edge in edges if edge.peer_kind == 'finding'])
        targets = await self.sources.target_labels([edge.peer_id for edge in edges if edge.peer_kind == 'target'])
        counts = await self.assets.finding_counts(chosen)
        degree: Dict[str, int] = {}

        for edge in edges:
            read = edge_read(edge)
            degree[read.source] = degree.get(read.source, 0) + 1
            degree[read.target] = degree.get(read.target, 0) + 1

        nodes = [asset_node(node_row(asset, counts.get(asset.id, 0)), degree.get(f'asset:{asset.id}', 0)) for asset in assets]
        peers = sorted({(edge.peer_kind, edge.peer_id) for edge in edges if edge.target_asset_id is None})

        for kind, object_id in peers:
            if kind == 'finding':
                title, severity, status = findings.get(object_id, (None, None, None))
                nodes.append(peer_node(kind, object_id, title, {'severity': severity, 'status': status, 'degree': degree.get(f'{kind}:{object_id}', 0)}))

            else:
                nodes.append(peer_node(kind, object_id, targets.get(object_id), {'degree': degree.get(f'{kind}:{object_id}', 0)}))

        return GraphRead(
            focus         = f'asset:{focus}' if focus is not None else None,
            depth         = depth,
            nodes         = [GraphNode(**node) for node in nodes],
            edges         = [edge_read(edge) for edge in edges],
            groups        = [GraphGroup(**group) for group in groups(nodes)],
            truncated     = truncated or omitted > 0,
            omitted_edges = omitted,
            node_limit    = limit,
        )
