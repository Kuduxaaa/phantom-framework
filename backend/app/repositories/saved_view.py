"""
Saved view queries.
"""

from typing import List, Optional

from sqlalchemy import func

from app.models import SavedView, ViewModule
from app.repositories.base import BaseRepository


class SavedViewRepository(BaseRepository[SavedView]):
    """
    Data access for saved views.
    """

    model = SavedView

    async def list_all(self, module: Optional[ViewModule] = None) -> List[SavedView]:
        """
        A workspace's views, pinned first, then by name.

        Args:
            module: Only views of this module.

        Returns:
            Views.
        """

        conditions = []

        if module is not None:
            conditions.append(SavedView.module == module)

        return await self.list(*conditions, order_by=(SavedView.pinned.desc(), func.lower(SavedView.name), SavedView.id))

    async def name_taken(self, module: ViewModule, name: str, exclude_id: Optional[int] = None) -> bool:
        """
        Whether a workspace already has a view of this module and name
        (case-insensitive).

        Args:
            module: View module.
            name: Candidate name.
            exclude_id: View being renamed.

        Returns:
            True when another view uses the name.
        """

        conditions = [
            SavedView.module == module,
            func.lower(SavedView.name) == name.lower(),
        ]

        if exclude_id is not None:
            conditions.append(SavedView.id != exclude_id)

        return await self.count(*conditions) > 0

    async def count_for_module(self, module: ViewModule) -> int:
        """
        Number of views a workspace holds for one module.
        """

        return await self.count(SavedView.module == module)
