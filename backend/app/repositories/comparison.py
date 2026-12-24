"""
Comparison queries.

Saved comparisons of a workspace are listed pinned first, then most recently
changed first. The flows a comparison references are read as summary
columns only, never their bodies.
"""

from typing import Any, Dict, Iterable, List, Optional

from sqlalchemy import func, select

from app.models import Comparison, ProxyFlow
from app.repositories.base import BaseRepository


FLOW_COLUMNS = (
    ProxyFlow.id,
    ProxyFlow.method,
    ProxyFlow.scheme,
    ProxyFlow.host,
    ProxyFlow.port,
    ProxyFlow.path,
    ProxyFlow.status_code,
    ProxyFlow.request_size,
    ProxyFlow.response_size,
    ProxyFlow.created_at,
)


class ComparisonRepository(BaseRepository[Comparison]):
    """
    Data access for comparisons.
    """

    model = Comparison

    async def saved_of(self, limit: int) -> List[Comparison]:
        """
        A workspace's saved comparisons, pinned first, then newest change
        first.

        Args:
            limit: Most comparisons returned.

        Returns:
            Saved comparisons.
        """

        changed = func.coalesce(Comparison.updated_at, Comparison.created_at)

        return await self.all(
            select(Comparison)
            .where(Comparison.saved.is_(True))
            .order_by(Comparison.pinned.desc(), changed.desc(), Comparison.id.desc())
            .limit(limit)
        )

    async def working(self) -> Optional[Comparison]:
        """
        The workspace's working comparison, if it has one.
        """

        rows = await self.all(
            select(Comparison)
            .where(Comparison.saved.is_(False))
            .order_by(Comparison.id)
            .limit(1)
        )

        return rows[0] if rows else None

    async def count_saved(self) -> int:
        """
        Saved comparisons of a workspace.
        """

        return await self.count(Comparison.saved.is_(True))

    async def flows(self, ids: Iterable[int]) -> Dict[int, Dict[str, Any]]:
        """
        Summary columns of the flows among `ids` that belong to a workspace.

        Args:
            ids: Flow ids.

        Returns:
            Columns by flow id; ids of deleted flows are
            left out.
        """

        candidates = sorted({int(flow_id) for flow_id in ids if flow_id is not None})

        if not candidates:
            return {}

        result = await self.session.execute(
            select(*FLOW_COLUMNS).where(ProxyFlow.id.in_(candidates))
        )

        return {int(row.id): dict(row._mapping) for row in result.all()}
