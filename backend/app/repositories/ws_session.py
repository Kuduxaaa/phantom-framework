"""
WebSocket session summary queries.
"""

from typing import Any, Dict, Sequence, Set

from sqlalchemy import func, insert, select, update

from app.models import ProxyFlow, WsSession
from app.repositories.base import BaseRepository


class WsSessionRepository(BaseRepository[WsSession]):
    """
    Data access for WebSocket session summaries.
    """

    model = WsSession

    async def for_flows(self, flow_ids: Sequence[int]) -> Dict[int, WsSession]:
        """
        The summaries of several flows, in one query.

        Args:
            flow_ids: Flow ids (any kind).

        Returns:
            {flow_id: summary} for the flows that have one.
        """

        ids = sorted(set(flow_ids))

        if not ids:
            return {}

        rows = await self.all(select(WsSession).where(WsSession.flow_id.in_(ids)))

        return {row.flow_id: row for row in rows}

    async def for_flow(self, flow_id: int) -> WsSession | None:
        """
        The summary of one flow.
        """

        return await self.session.scalar(select(WsSession).where(WsSession.flow_id == flow_id))

    async def existing(self, flow_ids: Sequence[int]) -> Set[int]:
        """
        Which of several flows still have a summary (were not deleted).

        Args:
            flow_ids: Flow ids.

        Returns:
            Ids that still exist.
        """

        if not flow_ids:
            return set()

        result = await self.session.execute(select(WsSession.flow_id).where(WsSession.flow_id.in_(sorted(set(flow_ids)))))

        return {int(row[0]) for row in result.all()}

    async def insert(self, values: Dict[str, Any]) -> None:
        """
        Insert one summary without loading it back.

        Args:
            values: Column values, with `flow_id`.
        """

        await self.session.execute(insert(WsSession).values(**values))

    async def set_values(self, flow_id: int, values: Dict[str, Any]) -> None:
        """
        Overwrite summary columns of one session.

        Args:
            flow_id: Session flow.
            values: Column values.
        """

        await self.session.execute(
            update(WsSession).where(WsSession.flow_id == flow_id).values(**values).execution_options(synchronize_session=False)
        )

    async def stored_bytes(self) -> int:
        """
        Frame payload bytes stored in a workspace.

        Returns:
            Sum of `stored_bytes` over the workspace's sessions.
        """

        total = await self.session.scalar(
            select(func.coalesce(func.sum(WsSession.stored_bytes), 0))
            .join(ProxyFlow, ProxyFlow.id == WsSession.flow_id)
        )

        return int(total or 0)

    async def count_all(self) -> int:
        """
        WebSocket sessions recorded in a workspace.

        Returns:
            Count.
        """

        total = await self.session.scalar(
            select(func.count(WsSession.id))
            .join(ProxyFlow, ProxyFlow.id == WsSession.flow_id)
        )

        return int(total or 0)
