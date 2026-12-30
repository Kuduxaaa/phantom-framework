"""
Storage statistics and retention queries on HTTP history.

A prune is described by a `PruneMatch`: flows recorded before a cutoff,
and/or flows up to a boundary id (the oldest ones), never annotated flows
unless they are included. The same match counts a dry run and deletes a
real one, so both always agree.

A flow's stored bytes are the sizes of its request and response bodies
(`flow_blobs`; a body shared by several flows counts for each) plus, for a
WebSocket session, the frame payload bytes it stored
(`ws_sessions.stored_bytes`); frames are deleted with their flow by the
database (ON DELETE CASCADE).
"""

from dataclasses import dataclass
from datetime import datetime
from typing import Dict, List, Optional, Tuple

from sqlalchemy import ColumnElement, delete, func, or_, select

from app.models import Annotation, AnnotationKind, FlowBlob, ProxyFlow, WsSession
from app.models.finding_request import FindingRequest
from app.repositories.annotation import AnnotationRepository
from app.repositories.base import BaseRepository
from app.repositories.flow_blobs import prune_orphans


FRAME_BYTES = (
    select(WsSession.stored_bytes)
    .where(WsSession.flow_id == ProxyFlow.id)
    .correlate(ProxyFlow)
    .scalar_subquery()
)

REQUEST_BYTES = select(FlowBlob.size).where(FlowBlob.sha256 == ProxyFlow.request_sha).correlate(ProxyFlow).scalar_subquery()

RESPONSE_BYTES = select(FlowBlob.size).where(FlowBlob.sha256 == ProxyFlow.response_sha).correlate(ProxyFlow).scalar_subquery()

BODY_BYTES = (
    func.coalesce(REQUEST_BYTES, 0)
    + func.coalesce(RESPONSE_BYTES, 0)
    + func.coalesce(FRAME_BYTES, 0)
)


def annotated_flow() -> ColumnElement:
    """
    Condition: the flow has an annotation (bookmark, note or tag).

    Returns:
        Correlated EXISTS on annotations.
    """

    return (
        select(Annotation.id)
        .where(Annotation.object_kind == AnnotationKind.FLOW, Annotation.object_id == ProxyFlow.id)
        .correlate(ProxyFlow)
        .exists()
    )


def evidence_flow() -> ColumnElement:
    """
    Condition: the flow is linked to a finding as evidence.

    Returns:
        Correlated EXISTS on finding links.
    """

    return select(FindingRequest.flow_id).where(FindingRequest.flow_id == ProxyFlow.id).correlate(ProxyFlow).exists()


@dataclass(frozen=True)
class PruneMatch:
    """
    The flows a prune deletes.

    Attributes:
        include_annotated: Annotated flows may be deleted.
        cutoff: Flows recorded before this time.
        boundary: Flows with an id up to this one.
    """
    include_annotated: bool = False
    cutoff:            Optional[datetime] = None
    boundary:          Optional[int] = None

    def eligible(self) -> List[ColumnElement]:
        """
        Conditions on the flows a prune may delete at all.

        Returns:
            Conditions leaving out evidence always, and annotated flows
            unless they may be deleted.
        """

        conditions: List[ColumnElement] = [~evidence_flow()]

        if not self.include_annotated:
            conditions.append(~annotated_flow())

        return conditions

    def survivors(self) -> List[ColumnElement]:
        """
        Eligible flows the age limit and boundary do not reach, oldest
        candidates for the next limit.

        Returns:
            Conditions.
        """

        conditions = self.eligible()

        if self.cutoff is not None:
            conditions.append(or_(ProxyFlow.created_at >= self.cutoff, ProxyFlow.created_at.is_(None)))

        if self.boundary is not None:
            conditions.append(ProxyFlow.id > self.boundary)

        return conditions

    def doomed(self) -> Optional[List[ColumnElement]]:
        """
        Conditions on the flows this match deletes.

        Returns:
            Conditions, or None when the match deletes nothing.
        """

        reasons: List[ColumnElement] = []

        if self.cutoff is not None:
            reasons.append(ProxyFlow.created_at < self.cutoff)

        if self.boundary is not None:
            reasons.append(ProxyFlow.id <= self.boundary)

        if not reasons:
            return None

        return [*self.eligible(), or_(*reasons)]


class FlowRetentionRepository(BaseRepository[ProxyFlow]):
    """
    Statistics, prune planning and prune deletes on proxy flows.
    """

    model = ProxyFlow

    async def totals(self) -> Tuple[int, int, int, Optional[datetime], Optional[datetime]]:
        """
        Size of a workspace's history.

        Returns:
            (flows, request body bytes, response body bytes, oldest
            created_at, newest created_at).
        """

        result = await self.session.execute(
            select(
                func.count(ProxyFlow.id),
                func.coalesce(func.sum(REQUEST_BYTES), 0),
                func.coalesce(func.sum(RESPONSE_BYTES), 0),
                func.min(ProxyFlow.created_at),
                func.max(ProxyFlow.created_at),
            )
        )

        flows, request_bytes, response_bytes, oldest, newest = result.one()

        return int(flows), int(request_bytes), int(response_bytes), oldest, newest

    async def by_source(self) -> Dict[str, int]:
        """
        Flows per source.

        Returns:
            {source value: count} for sources present.
        """

        result = await self.session.execute(
            select(ProxyFlow.source, func.count(ProxyFlow.id))
            .group_by(ProxyFlow.source)
        )

        return {source.value: int(count) for source, count in result.all()}

    async def annotated(self) -> int:
        """
        Flows of a workspace that carry an annotation.

        Returns:
            Count.
        """

        return await self.count(annotated_flow())

    async def measure(self, conditions: Optional[List[ColumnElement]]) -> Tuple[int, int]:
        """
        Count flows and their body bytes.

        Args:
            conditions: Conditions, or None for no flows.

        Returns:
            (flows, body bytes).
        """

        if conditions is None:
            return 0, 0

        result = await self.session.execute(
            select(func.count(ProxyFlow.id), func.coalesce(func.sum(BODY_BYTES), 0)).where(*conditions)
        )

        flows, size = result.one()

        return int(flows), int(size)

    async def nth_id(self, conditions: List[ColumnElement], offset: int) -> Optional[int]:
        """
        Id of the n-th oldest matching flow, or of the newest one when
        fewer match.

        Args:
            conditions: Conditions.
            offset: Zero-based position, oldest first.

        Returns:
            Flow id, or None when nothing matches.
        """

        query = select(ProxyFlow.id).where(*conditions)
        found = await self.session.scalar(query.order_by(ProxyFlow.id.asc()).offset(offset).limit(1))

        if found is not None:
            return int(found)

        last = await self.session.scalar(query.order_by(ProxyFlow.id.desc()).limit(1))

        return None if last is None else int(last)

    async def sizes(self, conditions: List[ColumnElement], after_id: int, limit: int) -> List[Tuple[int, int]]:
        """
        One page of matching flows with their body bytes, oldest first.

        Args:
            conditions: Conditions.
            after_id: Only flows with a larger id.
            limit: Page size.

        Returns:
            (id, body bytes) pairs.
        """

        result = await self.session.execute(
            select(ProxyFlow.id, BODY_BYTES)
            .where(*conditions, ProxyFlow.id > after_id)
            .order_by(ProxyFlow.id.asc())
            .limit(limit)
        )

        return [(int(flow_id), int(size)) for flow_id, size in result.all()]

    async def delete_matching(self, conditions: List[ColumnElement]) -> int:
        """
        Delete matching flows and their annotations, in the caller's
        transaction (annotations first, while the match still sees them).

        Args:
            conditions: Conditions from `PruneMatch.doomed`.

        Returns:
            Number of deleted flows.
        """

        await AnnotationRepository(self.session).forget(AnnotationKind.FLOW, select(ProxyFlow.id).where(*conditions))

        result = await self.session.execute(
            delete(ProxyFlow).where(*conditions).execution_options(synchronize_session=False)
        )

        await prune_orphans(self.session)

        return int(result.rowcount or 0)
