"""
One asset in full: its evidence page, edges with their far ends
resolved, history and how much research references it.

Far ends are read in one query per kind; findings, targets and flows
that are gone read as missing, never as errors.
"""

from typing import Dict, List, Optional, Tuple

from sqlalchemy import select

from app.core.bounty.match import matching_items
from app.models import BountyProgram, BountyScopeSnapshot
from app.core.assets.limits import MAX_RELATIONS_READ
from app.core.notes.links import LinkKind
from app.models import AnnotationKind, AssetObservation, AssetRelation, ResearchAsset
from app.repositories import AnnotationRepository, NoteLinkRepository
from app.schemas.assets import AssetDetail, AssetLinks, ObservationPage, RelationRead
from app.schemas.assets.asset import ProgramScopeItem
from app.services.assets.access import AssetAccess, decode_cursor, encode_cursor
from app.services.assets.views import asset_peer, event_read, object_peer, observation_read, relation_read, summary


HISTORY = 50

FIRST_OBSERVATIONS = 20

BACKLINKS = 1_000


class AssetDetailReader(AssetAccess):
    """
    Detail reads of assets.
    """

    async def observation_page(self, asset: ResearchAsset, cursor: Optional[str], limit: int, kind: Optional[str] = None) -> ObservationPage:
        """
        A page of an asset's observations, newest first, each flagged
        when its source record is gone.
        """

        rows = await self.observations.page(asset.id, decode_cursor(cursor), limit + 1, kind)
        more = len(rows) > limit
        rows = rows[:limit]
        exists = await self.existence(rows)
        items = [observation_read(row, exists.get(row.id)) for row in rows]
        last = rows[-1] if rows and more else None

        return ObservationPage(items=items, next_cursor=encode_cursor(last.observed_at, last.id) if last else None)

    async def existence(self, rows: List[AssetObservation]) -> Dict[int, bool]:
        """
        Whether the flow, finding or target behind each observation is
        still stored (scans are not checked).
        """

        found: Dict[int, bool] = {}
        flows = await self.sources.existing_flows([row.source_id for row in rows if row.source_kind == 'proxy_flow' and row.source_id])
        findings = await self.sources.finding_labels([row.source_id for row in rows if row.source_kind in ('finding', 'signature') and row.source_id])
        targets = await self.sources.target_labels([row.source_id for row in rows if row.source_kind == 'target' and row.source_id])

        for row in rows:
            if row.source_kind == 'proxy_flow':
                found[row.id] = row.source_id in flows

            elif row.source_kind in ('finding', 'signature'):
                found[row.id] = row.source_id in findings

            elif row.source_kind == 'target':
                found[row.id] = row.source_id in targets

        return found

    async def relation_reads(self, asset: ResearchAsset) -> List[RelationRead]:
        """
        Outgoing then incoming edges with their far ends.
        """

        outgoing, incoming = await self.relations.of_asset(asset.id, MAX_RELATIONS_READ)
        pairs: List[Tuple[AssetRelation, str, str, int]] = [(edge, 'out', edge.peer_kind, edge.peer_id) for edge in outgoing]
        pairs += [(edge, 'in', 'asset', edge.source_asset_id) for edge in incoming]

        asset_ids = [peer_id for _edge, _direction, kind, peer_id in pairs if kind == 'asset']
        assets = {row.id: row for row in await self.assets.of_workspace(asset_ids)}
        findings = await self.sources.finding_labels([peer_id for _e, _d, kind, peer_id in pairs if kind == 'finding'])
        targets = await self.sources.target_labels([peer_id for _e, _d, kind, peer_id in pairs if kind == 'target'])
        reads = []

        for edge, direction, kind, peer_id in pairs:
            if kind == 'asset':
                peer = asset_peer(assets.get(peer_id), peer_id)

            elif kind == 'finding':
                peer = object_peer(kind, peer_id, findings[peer_id][0] if peer_id in findings else None)

            else:
                peer = object_peer(kind, peer_id, targets.get(peer_id))

            reads.append(relation_read(edge, direction, peer))

        return reads

    async def detail(self, asset: ResearchAsset) -> AssetDetail:
        """
        The asset in full.
        """

        annotations = await AnnotationRepository(self.session).for_objects(AnnotationKind.ASSET, [asset.id])
        annotation = annotations[0] if annotations else None
        findings = await self.relations.peer_count(asset.id, 'finding')
        page = await self.observation_page(asset, None, FIRST_OBSERVATIONS)
        history = await self.events.recent(asset.id, HISTORY)
        notes = await NoteLinkRepository(self.session).backlinks(LinkKind.ASSET, asset.id, BACKLINKS)
        counts = asset.sources or {}

        links = AssetLinks(
            findings = findings,
            flows    = int((counts.get('proxy_flow') or {}).get('count', 0)),
            scans    = int((counts.get('scan') or {}).get('count', 0)) + int((counts.get('crawler') or {}).get('count', 0)),
            targets  = await self.relations.peer_count(asset.id, 'target'),
            notes    = len(notes),
        )

        return AssetDetail(
            **summary(asset, annotation, findings).model_dump(),
            note              = annotation.note if annotation else None,
            observations      = page.items,
            observations_next = page.next_cursor,
            relations         = await self.relation_reads(asset),
            history           = [event_read(row) for row in history],
            links             = links,
            program_scope     = await self.program_scope(asset),
        )

    async def program_scope(self, asset: ResearchAsset) -> List[ProgramScopeItem]:
        """
        The scope items of the programs linked to the workspace that name the
        asset's host, from each program's latest snapshot.
        """

        programs = (await self.session.execute(select(BountyProgram))).scalars().all()
        found: List[ProgramScopeItem] = []

        for program in programs:
            snapshot = (await self.session.execute(
                select(BountyScopeSnapshot).where(BountyScopeSnapshot.program_id == program.id).order_by(BountyScopeSnapshot.id.desc()).limit(1)
            )).scalar_one_or_none()

            if snapshot is None:
                continue

            for item in matching_items(list(snapshot.items or []), asset.host):
                found.append(ProgramScopeItem(
                    program_id=program.id, program=program.name, snapshot_id=snapshot.id, identifier=str(item.get('identifier') or ''),
                    asset_type=str(item.get('asset_type') or ''), in_scope=bool(item.get('in_scope')), bounty=item.get('bounty'),
                    max_severity=item.get('max_severity'), instruction=(item.get('instruction') or None),
                ))

        return found
