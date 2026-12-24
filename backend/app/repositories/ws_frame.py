"""
WebSocket frame queries.

Frames are read per session (flow) in sequence order with keyset paging
on `seq` (`uq_ws_frame_flow_seq`). The caller checks that the flow
belongs to the workspace first.
"""

from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Sequence

from sqlalchemy import ColumnElement, func, insert, select

from app.models import WsFrame
from app.repositories.base import BaseRepository


@dataclass
class FrameFilter:
    """
    Criteria for listing a session's frames.

    Attributes:
        after_seq: Frames after this sequence number (cursor).
        limit: Page size.
        directions: Any of these directions ('client', 'server').
        opcodes: Any of these numeric opcodes.
        search: Case-insensitive substring of the stored payload.
    """

    after_seq:  int = 0
    limit:      int = 200
    directions: Sequence[str] = ()
    opcodes:    Sequence[int] = ()
    search:     Optional[str] = None


class WsFrameRepository(BaseRepository[WsFrame]):
    """
    Data access for WebSocket frames.
    """

    model = WsFrame

    def _payload_contains(self, text: str) -> ColumnElement:
        """
        Case-insensitive substring match on the stored payload bytes.

        SQLite compares a BLOB with LIKE as text (ASCII case-insensitive);
        PostgreSQL needs the bytes as escaped text first.

        Args:
            text: Searched text.

        Returns:
            Condition on `WsFrame.payload`.
        """

        pattern = '%' + text.lower().replace('\\', '\\\\').replace('%', '\\%').replace('_', '\\_') + '%'

        if self.session.bind is not None and self.session.bind.dialect.name == 'postgresql':
            return func.lower(func.encode(WsFrame.payload, 'escape')).like(pattern, escape='\\')

        return func.lower(WsFrame.payload).like(pattern, escape='\\')

    def conditions(self, flow_id: int, criteria: FrameFilter) -> List[ColumnElement]:
        """
        Conditions of a frame filter, without the cursor.

        Args:
            flow_id: Session flow.
            criteria: Filter.

        Returns:
            Conditions combined with AND.
        """

        found: List[ColumnElement] = [WsFrame.flow_id == flow_id]

        if criteria.directions:
            found.append(WsFrame.direction.in_(sorted(set(criteria.directions))))

        if criteria.opcodes:
            found.append(WsFrame.opcode.in_(sorted(set(criteria.opcodes))))

        if criteria.search:
            found.append(self._payload_contains(criteria.search))

        return found

    async def page(self, flow_id: int, criteria: FrameFilter) -> List[WsFrame]:
        """
        One page of a session's frames in sequence order.

        Args:
            flow_id: Session flow.
            criteria: Filter and cursor.

        Returns:
            Frames with `seq > after_seq`, at most `limit`.
        """

        query = (
            select(WsFrame)
            .where(*self.conditions(flow_id, criteria), WsFrame.seq > criteria.after_seq)
            .order_by(WsFrame.seq.asc())
            .limit(criteria.limit)
        )

        return await self.all(query)

    async def by_seq(self, flow_id: int, seq: int) -> Optional[WsFrame]:
        """
        One frame of a session.

        Args:
            flow_id: Session flow.
            seq: Sequence number.

        Returns:
            The frame, or None.
        """

        return await self.session.scalar(select(WsFrame).where(WsFrame.flow_id == flow_id, WsFrame.seq == seq))

    async def for_flows(self, flow_ids: Sequence[int], limit: int) -> Dict[int, List[WsFrame]]:
        """
        The first frames of several sessions, for a HAR page.

        Args:
            flow_ids: Session flows.
            limit: Frames per session at most.

        Returns:
            {flow_id: frames in sequence order}.
        """

        found: Dict[int, List[WsFrame]] = {}

        for flow_id in sorted(set(flow_ids)):
            found[flow_id] = await self.page(flow_id, FrameFilter(limit=limit))

        return found

    async def insert_many(self, rows: List[Dict[str, Any]]) -> None:
        """
        Insert frames in one statement.

        Args:
            rows: Column values; every row has the same keys.
        """

        if rows:
            await self.session.execute(insert(WsFrame), rows)
