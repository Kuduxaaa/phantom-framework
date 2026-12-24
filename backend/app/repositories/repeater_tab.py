"""
Repeater tab queries.

Open tabs of a workspace are ordered by `position`, then id; positions are
rewritten as 0..n-1 whenever the order changes, so they stay dense.
Closed tabs are listed newest closed first.
"""

from typing import List, Sequence

from sqlalchemy import delete, func, select, update

from app.models import RepeaterSend, RepeaterTab
from app.repositories.base import BaseRepository


class RepeaterTabRepository(BaseRepository[RepeaterTab]):
    """
    Data access for Repeater tabs.
    """

    model = RepeaterTab

    async def open_tabs(self) -> List[RepeaterTab]:
        """
        A workspace's open tabs in order.
        """

        return await self.all(
            select(RepeaterTab)
            .where(RepeaterTab.closed_at.is_(None))
            .order_by(RepeaterTab.position, RepeaterTab.id)
        )

    async def closed_tabs(self, limit: int) -> List[RepeaterTab]:
        """
        A workspace's closed tabs, most recently closed first.

        Args:
            limit: Most tabs returned.

        Returns:
            Closed tabs.
        """

        return await self.all(
            select(RepeaterTab)
            .where(RepeaterTab.closed_at.is_not(None))
            .order_by(RepeaterTab.closed_at.desc(), RepeaterTab.id.desc())
            .limit(limit)
        )

    async def count_open(self) -> int:
        """
        Number of open tabs in a workspace.
        """

        return await self.count(RepeaterTab.closed_at.is_(None))

    async def next_position(self) -> int:
        """
        The position after the last open tab.
        """

        result = await self.session.execute(
            select(func.max(RepeaterTab.position)).where(RepeaterTab.closed_at.is_(None))
        )

        last = result.scalar_one()

        return 0 if last is None else int(last) + 1

    async def set_order(self, ids: Sequence[int]) -> None:
        """
        Give tabs the positions 0..n-1 in the order of `ids`.
        """

        for position, tab_id in enumerate(ids):
            await self.session.execute(
                update(RepeaterTab)
                .where(RepeaterTab.id == tab_id)
                .values(position=position)
                .execution_options(synchronize_session=False)
            )

    async def closed_beyond(self, keep: int) -> List[int]:
        """
        Ids of the closed tabs past the `keep` most recently closed.
        """

        result = await self.session.execute(
            select(RepeaterTab.id)
            .where(RepeaterTab.closed_at.is_not(None))
            .order_by(RepeaterTab.closed_at.desc(), RepeaterTab.id.desc())
            .offset(keep)
        )

        return [int(tab_id) for tab_id in result.scalars().all()]

    async def delete_ids(self, ids: Sequence[int]) -> int:
        """
        Delete tabs by id; their sends follow by ON DELETE CASCADE.

        Returns:
            Number of deleted tabs.
        """

        if not ids:
            return 0

        result = await self.session.execute(
            delete(RepeaterTab).where(RepeaterTab.id.in_(list(ids))).execution_options(synchronize_session=False)
        )

        return int(result.rowcount or 0)

    async def forget_flows(self, flow_ids: Sequence[int]) -> None:
        """
        Clear references to flows about to be deleted: the source flow of
        tabs and the recorded flow of sends. Tabs and sends keep their
        request text.

        Args:
            flow_ids: Flow ids.
        """

        if not flow_ids:
            return

        await self.session.execute(
            update(RepeaterTab)
            .where(RepeaterTab.source_flow_id.in_(list(flow_ids)))
            .values(source_flow_id=None)
            .execution_options(synchronize_session=False)
        )

        await self.session.execute(
            update(RepeaterSend)
            .where(RepeaterSend.flow_id.in_(list(flow_ids)))
            .values(flow_id=None)
            .execution_options(synchronize_session=False)
        )
