"""
Observation queries: which source records an asset was already seen
in, stored rows per source kind, pages of an asset's evidence, and the
derived rows a rebuild removes.
"""

from datetime import datetime
from typing import Dict, Iterable, List, Optional, Set, Tuple

from sqlalchemy import and_, delete, func, or_, select

from app.models import AssetObservation
from app.repositories.asset import chunks
from app.repositories.base import BaseRepository


class AssetObservationRepository(BaseRepository[AssetObservation]):
    """
    Data access for observations.
    """

    model = AssetObservation

    async def seen(self, asset_ids: Iterable[int], kind: str, refs: Iterable[str]) -> Set[Tuple[int, str]]:
        """
        (asset id, source ref) pairs already stored for one source kind.
        """

        ids = sorted(set(asset_ids))
        wanted = sorted(set(refs))
        found: Set[Tuple[int, str]] = set()

        if not ids or not wanted:
            return found

        for part in chunks(wanted):
            for id_part in chunks(ids):
                result = await self.session.execute(
                    select(AssetObservation.asset_id, AssetObservation.source_ref)
                    .where(AssetObservation.source_kind == kind, AssetObservation.asset_id.in_(id_part), AssetObservation.source_ref.in_(part))
                )
                found |= {(int(asset_id), str(ref)) for asset_id, ref in result.all()}

        return found

    async def stored(self, asset_ids: Iterable[int], kind: str) -> Dict[int, int]:
        """
        Stored observation rows per asset for one source kind.
        """

        found: Dict[int, int] = {}

        for part in chunks(sorted(set(asset_ids))):
            result = await self.session.execute(
                select(AssetObservation.asset_id, func.count())
                .where(AssetObservation.source_kind == kind, AssetObservation.asset_id.in_(part))
                .group_by(AssetObservation.asset_id)
            )
            found.update({int(asset_id): int(count) for asset_id, count in result.all()})

        return found

    async def page(self, asset_id: int, cursor: Optional[Tuple[datetime, int]], limit: int, kind: Optional[str] = None) -> List[AssetObservation]:
        """
        An asset's observations, newest first.
        """

        query = select(AssetObservation).where(AssetObservation.asset_id == asset_id)

        if kind:
            query = query.where(AssetObservation.source_kind == kind)

        if cursor is not None:
            at, last_id = cursor
            query = query.where(or_(AssetObservation.observed_at < at, and_(AssetObservation.observed_at == at, AssetObservation.id < last_id)))

        return await self.all(query.order_by(AssetObservation.observed_at.desc(), AssetObservation.id.desc()).limit(limit))

    async def source_ids(self, asset_id: int, kind: str, limit: int) -> List[int]:
        """
        Ids of the source records of one kind that showed an asset,
        newest first.
        """

        result = await self.session.execute(
            select(AssetObservation.source_id)
            .where(AssetObservation.asset_id == asset_id, AssetObservation.source_kind == kind, AssetObservation.source_id.is_not(None))
            .order_by(AssetObservation.observed_at.desc(), AssetObservation.id.desc())
            .limit(limit)
        )

        return [int(value) for value in result.scalars().all()]

    async def forget_kinds(self, kinds: Iterable[str]) -> int:
        """
        Delete a workspace's observations of some source kinds.

        Returns:
            Rows deleted.
        """

        result = await self.session.execute(
            delete(AssetObservation).where(AssetObservation.source_kind.in_(sorted(set(kinds))))
        )

        return int(result.rowcount or 0)
