"""
Saved asset graph views and investigation snapshots
(`docs/guides/assets.md`, "Saved views and snapshots"). Registered with
the transfer routes, before the inventory routes, so `/assets/graph/...`
is never read as an asset id.
"""

from datetime import datetime, timezone
from typing import List, Optional

from fastapi import APIRouter, Query, Response, status

from app.api.deps import Assets
from app.api.v1.assets.params import Filter
from app.core.assets.limits import DEFAULT_GRAPH_NODES, MAX_GRAPH_DEPTH, MAX_GRAPH_NODES
from app.schemas.assets.views import GraphViewCreate, GraphViewRead, GraphViewUpdate
from app.services.assets.graph_views import GraphViewService, snapshot_document


router = APIRouter(prefix='/assets/graph', tags=['assets'])


def views(assets: Assets) -> GraphViewService:
    return GraphViewService(assets.session, assets.bus)


@router.get('/views', response_model=List[GraphViewRead])
async def list_views(assets: Assets) -> List[GraphViewRead]:
    """
    The workspace's saved graph views, by name.
    """

    return await views(assets).list()


@router.post('/views', response_model=GraphViewRead, status_code=status.HTTP_201_CREATED)
async def create_view(payload: GraphViewCreate, assets: Assets) -> GraphViewRead:
    """
    Save what the graph shows under a name (unique in the workspace).
    """

    return await views(assets).create(payload)


@router.patch('/views/{view_id}', response_model=GraphViewRead)
async def update_view(view_id: int, payload: GraphViewUpdate, assets: Assets) -> GraphViewRead:
    """
    Rename a view, or replace its state with what the graph shows now.
    """

    return await views(assets).update(view_id, payload)


@router.delete('/views/{view_id}', status_code=status.HTTP_204_NO_CONTENT)
async def delete_view(view_id: int, assets: Assets) -> Response:
    """
    Delete a saved view; the inventory is not touched.
    """

    await views(assets).delete(view_id)

    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.get('/snapshot')
async def graph_snapshot(
    assets:           Assets,
    criteria:         Filter,
    focus:            Optional[int] = Query(default=None, ge=1),
    depth:            int = Query(default=1, ge=1, le=MAX_GRAPH_DEPTH),
    limit:            int = Query(default=DEFAULT_GRAPH_NODES, ge=1, le=MAX_GRAPH_NODES),
    include_findings: bool = True,
    include_targets:  bool = False,
    view:             Optional[str] = Query(default=None, max_length=120),
    reveal:           Optional[bool] = None,
) -> Response:
    """
    The graph as it is now, with what was asked and when, as a JSON
    investigation snapshot under the export redaction policy.
    """

    redact = await assets.exports.redacts(reveal)
    graph = await assets.graph.graph(criteria, focus, depth, limit, include_findings, include_targets)
    state = {
        'type': criteria.types, 'review': criteria.reviews, 'scope': criteria.scopes, 'search': criteria.search,
        'focus': focus, 'depth': depth, 'include_findings': include_findings, 'include_targets': include_targets,
    }
    stamp = datetime.now(timezone.utc).strftime('%Y%m%d-%H%M%S')

    return Response(
        content    = snapshot_document(graph, state, redact, view),
        media_type = 'application/json',
        headers    = {
            'Content-Disposition':    f'attachment; filename="asset-graph-{stamp}.json"',
            'X-Content-Type-Options': 'nosniff',
            'Cache-Control':          'no-store',
            'X-Phantom-Redacted':     'true' if redact else 'false',
            'X-Phantom-Entries':      str(len(graph.nodes)),
        },
    )
