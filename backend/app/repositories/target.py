"""
Target queries.
"""

from typing import Dict, List, Optional

from sqlalchemy import func, select

from app.models import Finding, Target, TargetStatus
from app.repositories.base import BaseRepository


class TargetRepository(BaseRepository[Target]):
    """
    Data access for targets.
    """

    model = Target

    async def list_all(
        self,
        status:   Optional[TargetStatus] = None,
        search:   Optional[str] = None,
    ) -> List[Target]:
        """
        List the targets of a workspace.

        Args:
            status: Optional status filter.
            search: Optional case-insensitive identifier substring.

        Returns:
            Targets ordered by identifier.
        """

        conditions = []

        if status is not None:
            conditions.append(Target.status == status)

        if search:
            conditions.append(func.lower(Target.identifier).contains(search.lower()))

        return await self.list(*conditions, order_by=(Target.identifier,))

    async def find_by_identifier(self, identifier: str) -> Optional[Target]:
        """
        Find a target by its identifier inside a workspace.

        Args:
            identifier: Exact, case-insensitive identifier.

        Returns:
            The target or None.
        """

        query = select(Target).where(
            func.lower(Target.identifier) == identifier.lower(),
        )

        result = await self.session.execute(query)

        return result.scalars().first()

    async def finding_counts(self, target_ids: List[int]) -> Dict[int, int]:
        """
        Count findings for several targets in one query.

        Args:
            target_ids: Target primary keys.

        Returns:
            Mapping of target id to finding count (missing ids have none).
        """

        if not target_ids:
            return {}

        query = (
            select(Finding.target_id, func.count(Finding.id))
            .where(Finding.target_id.in_(target_ids))
            .group_by(Finding.target_id)
        )

        result = await self.session.execute(query)

        return {target_id: count for target_id, count in result.all()}
