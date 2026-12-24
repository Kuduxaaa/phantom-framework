"""
Saved asset graph views and investigation snapshots
(`docs/guides/assets.md`, "Saved views and snapshots").

A view is a name and the graph's state; a vault keeps at most
`MAX_VIEWS`. A snapshot is the graph as it is now, with its state and
time, as one JSON document under the export redaction policy: labels and
edge details are masked like an asset export when the policy redacts.
"""

import json

from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError

from app.core.exceptions import ConflictError, NotFoundError
from app.core.redaction import redact_data, redact_text
from app.models.asset_graph_view import AssetGraphView
from app.schemas.assets import GraphRead
from app.schemas.assets.views import GraphViewCreate, GraphViewRead, GraphViewUpdate
from app.services.base import BaseService


MAX_VIEWS = 50

EVENT = 'asset_graph_view.updated'


def masked_graph(graph: GraphRead) -> Dict[str, Any]:
    """
    A graph as JSON with credentials masked in labels and edge details.
    """

    data = graph.model_dump(mode='json')

    for node in data['nodes']:
        node['label'] = redact_text(node['label'])

    for edge in data['edges']:
        edge['details'] = redact_data(edge.get('details') or {})

    return data


def snapshot_document(vault_id: int, graph: GraphRead, state: Dict[str, Any], redact: bool, name: Optional[str]) -> bytes:
    """
    The investigation snapshot: when, what was asked, and the graph.
    """

    document = {
        'vault_id':    vault_id,
        'exported_at': datetime.now(timezone.utc).isoformat(),
        'view':        name,
        'state':       state,
        'redacted':    redact,
        'nodes':       len(graph.nodes),
        'edges':       len(graph.edges),
        'graph':       masked_graph(graph) if redact else graph.model_dump(mode='json'),
    }

    return json.dumps(document, indent=2, ensure_ascii=False).encode('utf-8')


class GraphViewService(BaseService):
    """
    Saved graph views of a vault.
    """

    async def owned(self, vault_id: int, view_id: int) -> AssetGraphView:
        row = await self.session.get(AssetGraphView, view_id)

        if row is None or row.vault_id != vault_id:
            raise NotFoundError('Graph view', view_id)

        return row

    async def list(self, vault_id: int) -> List[GraphViewRead]:
        rows = (await self.session.execute(select(AssetGraphView).where(AssetGraphView.vault_id == vault_id).order_by(func.lower(AssetGraphView.name)))).scalars().all()

        return [GraphViewRead.model_validate(row) for row in rows]

    async def create(self, vault_id: int, payload: GraphViewCreate) -> GraphViewRead:
        count = (await self.session.execute(select(func.count()).select_from(AssetGraphView).where(AssetGraphView.vault_id == vault_id))).scalar_one()

        if count >= MAX_VIEWS:
            raise ConflictError(f'A workspace keeps at most {MAX_VIEWS} graph views', details={'limit': MAX_VIEWS})

        row = AssetGraphView(vault_id=vault_id, name=payload.name, state=payload.state.model_dump(mode='json', exclude_none=True))
        self.session.add(row)
        await self.saved(vault_id, row.name)
        await self.announce(EVENT, {'action': 'created', 'id': row.id}, vault_id=vault_id)

        return GraphViewRead.model_validate(row)

    async def update(self, vault_id: int, view_id: int, payload: GraphViewUpdate) -> GraphViewRead:
        row = await self.owned(vault_id, view_id)

        if payload.name is not None:
            row.name = payload.name

        if payload.state is not None:
            row.state = payload.state.model_dump(mode='json', exclude_none=True)

        row.updated_at = datetime.now(timezone.utc)
        await self.saved(vault_id, row.name)
        await self.announce(EVENT, {'action': 'updated', 'id': row.id}, vault_id=vault_id)

        return GraphViewRead.model_validate(row)

    async def delete(self, vault_id: int, view_id: int) -> None:
        row = await self.owned(vault_id, view_id)
        await self.session.delete(row)
        await self.commit()
        await self.announce(EVENT, {'action': 'deleted', 'id': view_id}, vault_id=vault_id)

    async def saved(self, vault_id: int, name: str) -> None:
        try:
            await self.commit()
        except IntegrityError as error:
            await self.session.rollback()
            raise ConflictError(f'A graph view named "{name}" already exists', details={'name': name}) from error
