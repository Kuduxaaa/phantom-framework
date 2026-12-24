"""
Relation queries: existing edges by their identity, an asset's edges,
the edges among a set of assets, and edges whose finding or target is
gone.
"""

from typing import Dict, Iterable, List, Tuple

from sqlalchemy import delete, or_, select

from app.models import AssetRelation, Finding, Target
from app.repositories.asset import chunks
from app.repositories.base import BaseRepository


EdgeKey = Tuple[int, str, str, int]
"""
(source asset, relation, peer kind, peer id).
"""


class AssetRelationRepository(BaseRepository[AssetRelation]):
    """
    Data access for relations.
    """

    model = AssetRelation

    async def by_keys(self, source_ids: Iterable[int]) -> Dict[EdgeKey, AssetRelation]:
        """
        Every edge leaving some assets, by identity.
        """

        found: Dict[EdgeKey, AssetRelation] = {}

        for part in chunks(sorted(set(source_ids))):
            for edge in await self.all(select(AssetRelation).where(AssetRelation.source_asset_id.in_(part))):
                found[(edge.source_asset_id, edge.relation, edge.peer_kind, edge.peer_id)] = edge

        return found

    async def of_asset(self, asset_id: int, limit: int) -> Tuple[List[AssetRelation], List[AssetRelation]]:
        """
        (outgoing, incoming) edges of one asset, newest first, each at
        most `limit`.
        """

        outgoing = await self.all(
            select(AssetRelation).where(AssetRelation.source_asset_id == asset_id)
            .order_by(AssetRelation.last_seen_at.desc(), AssetRelation.id.desc()).limit(limit)
        )
        incoming = await self.all(
            select(AssetRelation).where(AssetRelation.target_asset_id == asset_id)
            .order_by(AssetRelation.last_seen_at.desc(), AssetRelation.id.desc()).limit(limit)
        )

        return outgoing, incoming

    async def touching(self, asset_ids: Iterable[int], limit: int) -> List[AssetRelation]:
        """
        Edges of a workspace that start or end at any of some assets.
        """

        found: Dict[int, AssetRelation] = {}

        for part in chunks(sorted(set(asset_ids))):
            rows = await self.all(
                select(AssetRelation)
                .where(or_(AssetRelation.source_asset_id.in_(part), AssetRelation.target_asset_id.in_(part)))
                .order_by(AssetRelation.id)
                .limit(limit)
            )
            found.update({edge.id: edge for edge in rows})

            if len(found) >= limit:
                break

        return [found[key] for key in sorted(found)][:limit]

    async def peer_count(self, asset_id: int, peer_kind: str) -> int:
        """
        Edges of an asset to findings or targets.
        """

        return await self.count(AssetRelation.source_asset_id == asset_id, AssetRelation.peer_kind == peer_kind)

    async def forget_missing_peers(self) -> int:
        """
        Delete edges to findings and targets that no longer exist in the
        workspace.

        Returns:
            Edges deleted.
        """

        findings = select(Finding.id).join(Target, Finding.target_id == Target.id)
        targets = select(Target.id)
        total = 0

        for kind, alive in (('finding', findings), ('target', targets)):
            result = await self.session.execute(
                delete(AssetRelation).where(AssetRelation.peer_kind == kind, AssetRelation.peer_id.not_in(alive))
            )
            total += int(result.rowcount or 0)

        return total

    async def of_workspace(self) -> List[AssetRelation]:
        """
        Every edge of a workspace (a rebuild rewrites their provenance).
        """

        return await self.all(select(AssetRelation).order_by(AssetRelation.id))

    async def delete_ids(self, ids: Iterable[int]) -> None:
        """
        Delete edges by id.
        """

        for part in chunks(sorted(set(ids))):
            await self.session.execute(delete(AssetRelation).where(AssetRelation.id.in_(part)))
