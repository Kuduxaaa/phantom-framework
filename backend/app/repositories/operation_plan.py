"""
Data access for operation plans.
"""

from typing import List, Optional

from sqlalchemy import select
from sqlalchemy.orm import selectinload

from app.models import OperationPlan
from app.repositories.base import BaseRepository


class OperationPlanRepository(BaseRepository[OperationPlan]):
    """
    Queries on `operation_plans`, with objectives and facts loaded.
    """

    model = OperationPlan

    async def loaded(self, plan_id: int) -> Optional[OperationPlan]:
        """
        One plan with its objectives and facts eagerly loaded, by id.
        """

        query = (
            select(OperationPlan)
            .where(OperationPlan.id == plan_id)
            .options(selectinload(OperationPlan.objectives), selectinload(OperationPlan.facts))
        )

        return (await self.session.execute(query)).scalars().first()

    async def list_all(self, conversation_id: Optional[int] = None, target_id: Optional[int] = None) -> List[OperationPlan]:
        """
        Plans with their objectives and facts, newest first, optionally
        restricted to one conversation or target.
        """

        conditions = []

        if conversation_id is not None:
            conditions.append(OperationPlan.conversation_id == conversation_id)

        if target_id is not None:
            conditions.append(OperationPlan.target_id == target_id)

        query = (
            select(OperationPlan)
            .where(*conditions)
            .options(selectinload(OperationPlan.objectives), selectinload(OperationPlan.facts))
            .order_by(OperationPlan.id.desc())
        )

        return list((await self.session.execute(query)).scalars().all())
