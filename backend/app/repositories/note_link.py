"""
Queries over the references notes make (`note_links`).
"""

from typing import Dict, List, Sequence, Tuple

from sqlalchemy import and_, delete, func, insert, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.notes.links import LinkKind
from app.models import Note, NoteLink


class NoteLinkRepository:
    """
    Data access for note references.

    Attributes:
        session: Database session of the current unit of work.
    """

    def __init__(self, session: AsyncSession):
        self.session = session

    async def replace(self, note: Note, pairs: Sequence[Tuple[LinkKind, int]]) -> None:
        """
        Make a note's stored references exactly the given ones.

        Args:
            note: The note (flushed, with an id).
            pairs: Distinct (kind, id) pairs.
        """

        await self.session.execute(delete(NoteLink).where(NoteLink.note_id == note.id))

        if pairs:
            await self.session.execute(insert(NoteLink), [
                {'note_id': note.id, 'kind': kind.value, 'object_id': object_id}
                for kind, object_id in pairs
            ])

    async def backlinks(self, kind: LinkKind, object_id: int, limit: int) -> List[int]:
        """
        Ids of the notes of a workspace that reference one object, most
        recently changed first.
        """

        return await self.citing([(kind, object_id)], limit)

    async def citing(self, targets: Sequence[Tuple[LinkKind, int]], limit: int) -> List[int]:
        """
        Ids of the notes of a workspace that reference any of several objects
        (one document under its names), most recently changed first, each
        once.
        """

        if not targets:
            return []

        named = or_(*(and_(NoteLink.kind == kind.value, NoteLink.object_id == object_id) for kind, object_id in targets))

        result = await self.session.execute(
            select(NoteLink.note_id)
            .join(Note, Note.id == NoteLink.note_id)
            .where(named)
            .group_by(NoteLink.note_id, Note.updated_at)
            .order_by(Note.updated_at.desc(), NoteLink.note_id.desc())
            .limit(limit)
        )

        return [int(note_id) for note_id in result.scalars().all()]

    async def counts(self, note_ids: Sequence[int]) -> Dict[int, int]:
        """
        How many objects each note references.
        """

        if not note_ids:
            return {}

        result = await self.session.execute(
            select(NoteLink.note_id, func.count())
            .where(NoteLink.note_id.in_(list(note_ids)))
            .group_by(NoteLink.note_id)
        )

        return {int(note_id): int(count) for note_id, count in result.all()}

    async def edges(self, include_archived: bool, limit: int) -> List[Tuple[int, str, int]]:
        """
        References of a workspace's notes as (note id, kind, object id).

        Args:
            include_archived: Take archived notes' references too.
            limit: Most edges returned.

        Returns:
            Edges ordered by note, then kind and object.
        """

        query = (
            select(NoteLink.note_id, NoteLink.kind, NoteLink.object_id)
            .join(Note, Note.id == NoteLink.note_id)
            .order_by(NoteLink.note_id, NoteLink.kind, NoteLink.object_id)
            .limit(limit)
        )

        if not include_archived:
            query = query.where(Note.archived_at.is_(None))

        result = await self.session.execute(query)

        return [(int(note_id), kind, int(object_id)) for note_id, kind, object_id in result.all()]
