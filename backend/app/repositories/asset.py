"""
Asset queries: lookups by identity, pages, counts and bulk changes.

Identities are looked up in chunks, so one sync step costs a handful of
queries however many assets its flows name.
"""

from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

from sqlalchemy import func, select, update

from app.core.findings.remediation import CLOSED
from app.models import AssetRelation, Finding, ResearchAsset
from app.repositories.asset_query import AssetFilter, after_cursor, conditions, order_by
from app.repositories.base import BaseRepository


CHUNK = 400

Identity = Tuple[str, str]


def chunks(values: Sequence[Any], size: int = CHUNK) -> Iterable[Sequence[Any]]:
    """
    Consecutive slices of at most `size` values.
    """

    for start in range(0, len(values), size):
        yield values[start:start + size]


class AssetRepository(BaseRepository[ResearchAsset]):
    """
    Data access for assets.
    """

    model = ResearchAsset

    async def by_identities(self, identities: Iterable[Identity]) -> Dict[Identity, ResearchAsset]:
        """
        Existing assets of a workspace by (type, key).

        Args:
            identities: (type, key) pairs.

        Returns:
            Assets found, by identity.
        """

        wanted = set(identities)
        keys = sorted({key for _type, key in wanted})
        found: Dict[Identity, ResearchAsset] = {}

        for part in chunks(keys):
            rows = await self.all(select(ResearchAsset).where(ResearchAsset.key.in_(part)))

            for asset in rows:
                identity = (asset.asset_type, asset.key)

                if identity in wanted:
                    found[identity] = asset

        return found

    async def of_workspace(self, ids: Iterable[int]) -> List[ResearchAsset]:
        """
        The assets among `ids` that belong to a workspace, by id.
        """

        candidates = sorted(set(ids))
        found: List[ResearchAsset] = []

        for part in chunks(candidates):
            found += await self.all(select(ResearchAsset).where(ResearchAsset.id.in_(part)).order_by(ResearchAsset.id))

        return found

    async def page(self, criteria: AssetFilter, sort: str, cursor: Optional[Tuple[Any, int]], limit: int) -> List[ResearchAsset]:
        """
        One page of a filtered list.

        Args:
            criteria: Filter.
            sort: Sort name (`app.repositories.asset_query.SORTS`).
            cursor: (sort value, id) of the last row of the previous page.
            limit: Most rows.

        Returns:
            Assets in order.
        """

        query = select(ResearchAsset).where(*conditions(criteria))

        if cursor is not None:
            query = query.where(after_cursor(sort, *cursor))

        return await self.all(query.order_by(*order_by(sort)).limit(limit))

    async def total(self, criteria: AssetFilter) -> int:
        """
        Assets a filter selects.
        """

        return await self.count(*conditions(criteria))

    async def grouped(self, column: Any) -> Dict[str, int]:
        """
        Asset counts of a workspace by one column.
        """

        result = await self.session.execute(
            select(column, func.count()).group_by(column)
        )

        return {str(value): int(count) for value, count in result.all()}

    async def endpoint_counts(self, hosts: Iterable[str]) -> Dict[str, int]:
        """
        Endpoints per host, for the per-host bound.
        """

        found: Dict[str, int] = {}

        for part in chunks(sorted(set(hosts))):
            result = await self.session.execute(
                select(ResearchAsset.host, func.count())
                .where(ResearchAsset.asset_type == 'endpoint', ResearchAsset.host.in_(part))
                .group_by(ResearchAsset.host)
            )
            found.update({str(host): int(count) for host, count in result.all()})

        return found

    async def finding_counts(self, asset_ids: Iterable[int]) -> Dict[int, int]:
        """
        Open findings per asset; closed ones are left out.
        """

        found: Dict[int, int] = {}

        for part in chunks(sorted(set(asset_ids))):
            result = await self.session.execute(
                select(AssetRelation.source_asset_id, func.count())
                .join(Finding, Finding.id == AssetRelation.peer_id)
                .where(AssetRelation.source_asset_id.in_(part), AssetRelation.peer_kind == 'finding', Finding.status.not_in(CLOSED))
                .group_by(AssetRelation.source_asset_id)
            )
            found.update({int(asset_id): int(count) for asset_id, count in result.all()})

        return found

    async def set_review(self, ids: Sequence[int], review: str, at: Any) -> List[Tuple[int, str]]:
        """
        Set the review state of some assets of a workspace.

        Returns:
            (id, previous review) of the assets that changed.
        """

        changed: List[Tuple[int, str]] = []

        for part in chunks(sorted(set(ids))):
            result = await self.session.execute(
                select(ResearchAsset.id, ResearchAsset.review)
                .where(ResearchAsset.id.in_(part), ResearchAsset.review != review)
            )
            rows = [(int(asset_id), str(previous)) for asset_id, previous in result.all()]

            if rows:
                await self.session.execute(
                    update(ResearchAsset)
                    .where(ResearchAsset.id.in_([asset_id for asset_id, _ in rows]))
                    .values(review=review, reviewed_at=at)
                    .execution_options(synchronize_session='fetch')
                )

            changed += rows

        return changed

    async def scoped_rows(self) -> List[Tuple[int, Optional[str], str]]:
        """
        (id, host, scope) of every asset of a workspace.
        """

        result = await self.session.execute(
            select(ResearchAsset.id, ResearchAsset.host, ResearchAsset.scope)
        )

        return [(int(asset_id), host, str(scope)) for asset_id, host, scope in result.all()]

    async def set_scope(self, ids: Sequence[int], scope: str) -> None:
        """
        Set the computed scope of some assets.
        """

        for part in chunks(list(ids)):
            await self.session.execute(
                update(ResearchAsset).where(ResearchAsset.id.in_(part)).values(scope=scope).execution_options(synchronize_session='fetch')
            )
