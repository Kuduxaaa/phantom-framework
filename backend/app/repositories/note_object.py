"""
Labels of the research objects notes reference.

A reference is a kind and an id that SQL cannot check, so reads ask, per
kind, which of the ids exist and what they are called now. One query per kind, never one per
reference.
"""

from typing import Any, Dict, Iterable, List, Tuple

from sqlalchemy import Select, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.notes.links import LinkKind
from app.models import Attack, Comparison, Finding, Note, PayloadCollection, ProxyFlow, RepeaterTab, ResearchAsset, Scan, Target, ResearchFile


LABEL_CHARS = 200


def flow_label(method: str, host: str, path: str) -> str:
    """
    A request as `METHOD host/path`; the query string is left out.
    """

    return f'{method} {host}{path}'


def label_query(kind: LinkKind) -> Tuple[Select, Any]:
    """
    A select of (id, label parts...) for one kind in a workspace, and the id
    column to filter on.
    """

    if kind == LinkKind.FLOW:
        return select(ProxyFlow.id, ProxyFlow.method, ProxyFlow.host, ProxyFlow.path), ProxyFlow.id

    if kind == LinkKind.TARGET:
        return select(Target.id, Target.identifier), Target.id

    if kind == LinkKind.FINDING:
        query = select(Finding.id, Finding.title).join(Target, Finding.target_id == Target.id)

        return query, Finding.id

    if kind == LinkKind.SCAN:
        query = select(Scan.id, Scan.scan_type, Target.identifier).join(Target, Scan.target_id == Target.id)

        return query, Scan.id

    if kind == LinkKind.ASSET:
        return select(ResearchAsset.id, ResearchAsset.value), ResearchAsset.id

    if kind == LinkKind.NOTE:
        return select(Note.id, Note.title), Note.id

    if kind == LinkKind.PAYLOADS:
        return select(PayloadCollection.id, PayloadCollection.name), PayloadCollection.id

    if kind == LinkKind.ATTACK:
        return select(Attack.id, Attack.name), Attack.id

    if kind == LinkKind.COMPARISON:
        return select(Comparison.id, Comparison.title), Comparison.id

    if kind == LinkKind.FILE:
        return select(ResearchFile.id, ResearchFile.name), ResearchFile.id

    return select(RepeaterTab.id, RepeaterTab.name), RepeaterTab.id


def label_of(kind: LinkKind, object_id: int, parts: Tuple[Any, ...]) -> str:
    """
    The label of one object from the columns its query selected.
    """

    if kind == LinkKind.FLOW:
        return flow_label(*parts)

    if kind == LinkKind.SCAN:
        scan_type, identifier = parts
        name = getattr(scan_type, 'value', scan_type)

        return f'{name} scan of {identifier}'

    if kind == LinkKind.REPEATER:
        return parts[0] or f'Repeater tab {object_id}'

    if kind == LinkKind.COMPARISON:
        return parts[0] or 'Working comparison'

    return str(parts[0])


class NoteObjectRepository:
    """
    Current labels of referenced objects.

    Attributes:
        session: Database session of the current unit of work.
    """

    def __init__(self, session: AsyncSession):
        self.session = session

    async def labels(self, kind: LinkKind, ids: Iterable[int]) -> Dict[int, str]:
        """
        Labels of the ids that are objects of a workspace.

        Args:
            kind: Object kind.
            ids: Referenced ids.

        Returns:
            Label by id; ids that are not objects of the workspace are left
            out.
        """

        candidates = sorted(set(ids))

        if not candidates:
            return {}

        query, column = label_query(kind)
        result = await self.session.execute(query.where(column.in_(candidates)))

        return {int(row[0]): label_of(kind, int(row[0]), tuple(row[1:]))[:LABEL_CHARS] for row in result.all()}

    async def file_notes(self, file_ids: Iterable[int]) -> Dict[int, int]:
        """
        The notes behind note-backed files of a workspace.

        Args:
            file_ids: Referenced file ids.

        Returns:
            Note id by file id, for the files that are notes.
        """

        candidates = sorted(set(file_ids))

        if not candidates:
            return {}

        result = await self.session.execute(
            select(ResearchFile.id, ResearchFile.note_id)
            .where(ResearchFile.id.in_(candidates), ResearchFile.note_id.is_not(None))
        )

        return {int(file_id): int(note_id) for file_id, note_id in result.all()}

    async def note_files(self, note_id: int) -> List[int]:
        """
        Ids of the files a note of a workspace backs.
        """

        result = await self.session.execute(
            select(ResearchFile.id).where(ResearchFile.note_id == note_id)
        )

        return [int(file_id) for file_id in result.scalars().all()]
