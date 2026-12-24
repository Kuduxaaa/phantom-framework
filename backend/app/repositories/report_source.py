"""
The research objects a report reads: findings, evidence requests and
embedded notes, each limited to the report's workspace, one query per kind.
"""

from typing import Any, Dict, Iterable, List, Tuple

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.models import Finding, Note, NoteLink, ProxyFlow, Target


class ReportSourceRepository:
    """
    Workspace-scoped reads of the objects reports show.

    Attributes:
        session: Database session of the current unit of work.
    """

    def __init__(self, session: AsyncSession):
        self.session = session

    async def findings(self, ids: Iterable[int]) -> Dict[int, Finding]:
        """
        Findings of a workspace by id, their target loaded; others left out.
        """

        wanted = sorted(set(ids))

        if not wanted:
            return {}

        result = await self.session.execute(
            select(Finding)
            .join(Target, Finding.target_id == Target.id)
            .where(Finding.id.in_(wanted))
            .options(selectinload(Finding.target))
        )

        return {finding.id: finding for finding in result.scalars().all()}

    async def flows(self, ids: Iterable[int]) -> Dict[int, Dict[str, Any]]:
        """
        Request lines of history flows of a workspace by id; bodies are not
        read.
        """

        wanted = sorted(set(ids))

        if not wanted:
            return {}

        result = await self.session.execute(
            select(
                ProxyFlow.id, ProxyFlow.method, ProxyFlow.scheme, ProxyFlow.host, ProxyFlow.port, ProxyFlow.path,
                ProxyFlow.query, ProxyFlow.status_code, ProxyFlow.source, ProxyFlow.created_at,
            ).where(ProxyFlow.id.in_(wanted))
        )

        return {int(row.id): dict(row._mapping) for row in result.all()}

    async def exchanges(self, ids: Iterable[int]) -> Dict[int, ProxyFlow]:
        """
        History flows of a workspace by id, with headers and bodies.
        """

        wanted = sorted(set(ids))

        if not wanted:
            return {}

        result = await self.session.execute(select(ProxyFlow).where(ProxyFlow.id.in_(wanted)))

        return {flow.id: flow for flow in result.scalars().all()}

    async def notes(self, ids: Iterable[int]) -> Dict[int, Tuple[str, str]]:
        """
        Title and body of notes of a workspace by id.
        """

        wanted = sorted(set(ids))

        if not wanted:
            return {}

        result = await self.session.execute(select(Note.id, Note.title, Note.body).where(Note.id.in_(wanted)))

        return {int(row.id): (row.title, row.body) for row in result.all()}

    async def flows_noted_with(self, finding_id: int, limit: int) -> List[int]:
        """
        Flows referenced by the notes that reference a finding, oldest
        reference first.

        Args:
            finding_id: The finding.
            limit: Most ids to return.

        Returns:
            Flow ids; they may no longer exist.
        """

        notes = select(NoteLink.note_id).where(NoteLink.kind == 'finding', NoteLink.object_id == finding_id)

        result = await self.session.execute(
            select(NoteLink.object_id)
            .where(NoteLink.kind == 'flow', NoteLink.note_id.in_(notes))
            .order_by(NoteLink.note_id, NoteLink.object_id)
            .limit(limit)
        )

        return list(dict.fromkeys(int(row[0]) for row in result.all()))
