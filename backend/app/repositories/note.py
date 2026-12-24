"""
Note queries: filtered, ranked keyset pages (`note_query`) and lookups.
"""

from datetime import datetime
from typing import Any, List, Optional, Sequence, Tuple

from sqlalchemy import func, select, update
from sqlalchemy.orm import defer

from app.core.notes.limits import EXCERPT_CHARS
from app.models import Note
from app.repositories.base import BaseRepository
from app.repositories.note_query import NoteFilter, after_cursor, filter_conditions, rank_of


class NoteRepository(BaseRepository[Note]):
    """
    Data access for notes.
    """

    model = Note

    async def search(self, criteria: NoteFilter) -> List[Tuple[Note, str, int]]:
        """
        One page of notes, without loading whole bodies.

        Args:
            criteria: Filters, terms and cursor.

        Returns:
            (note, start of its body, rank) per row, best first.
        """

        rank = rank_of(criteria.terms)
        conditions = filter_conditions(criteria)

        if criteria.cursor is not None:
            conditions.append(after_cursor(rank, criteria.cursor))

        query = (
            select(Note, func.substr(Note.body, 1, EXCERPT_CHARS * 2), rank)
            .options(defer(Note.body))
            .where(*conditions)
            .order_by(rank.desc(), Note.updated_at.desc(), Note.id.desc())
            .limit(criteria.limit)
        )

        result = await self.session.execute(query)

        return [(note, head or '', int(score)) for note, head, score in result.all()]

    async def with_heads(self, ids: Sequence[int]) -> List[Tuple[Note, str]]:
        """
        Notes of a workspace by id with the start of their bodies, in the
        order of `ids`; unknown ids are left out.
        """

        if not ids:
            return []

        result = await self.session.execute(
            select(Note, func.substr(Note.body, 1, EXCERPT_CHARS * 2))
            .options(defer(Note.body))
            .where(Note.id.in_(sorted(set(ids))))
        )

        found = {note.id: (note, head or '') for note, head in result.all()}

        return [found[note_id] for note_id in ids if note_id in found]

    async def count_all(self) -> int:
        """
        Notes of a workspace, archived ones included.
        """

        return await self.count()

    async def listing(self, include_archived: bool) -> List[Tuple[int, str]]:
        """
        Id and title of a workspace's notes, by id.
        """

        query = select(Note.id, Note.title).order_by(Note.id)

        if not include_archived:
            query = query.where(Note.archived_at.is_(None))

        result = await self.session.execute(query)

        return [(int(note_id), title) for note_id, title in result.all()]

    async def in_folders(self, folder_ids: Optional[Sequence[int]], archived: bool, limit: int) -> List[Note]:
        """
        Notes of some folders (None: the whole workspace), oldest first.

        Args:
            folder_ids: Folders, or None for every note.
            archived: Include archived notes.
            limit: Most notes returned.

        Returns:
            Notes with their bodies.
        """

        conditions: List[Any] = []

        if folder_ids is not None:
            conditions.append(Note.folder_id.in_(list(folder_ids) or [-1]))

        if not archived:
            conditions.append(Note.archived_at.is_(None))

        return await self.list(*conditions, order_by=(Note.id,), limit=limit)

    async def titles(self, ids: Sequence[int]) -> List[Tuple[int, str, Optional[datetime]]]:
        """
        Id, title and archive time of the given notes of a workspace.
        """

        if not ids:
            return []

        result = await self.session.execute(
            select(Note.id, Note.title, Note.archived_at)
            .where(Note.id.in_(sorted(set(ids))))
            .order_by(Note.id)
        )

        return [(int(note_id), title, archived_at) for note_id, title, archived_at in result.all()]

    async def move_out_of(self, folder_id: int, parent_id: Optional[int], now: datetime) -> None:
        """
        Move every note of a folder to another folder (None: top level).

        Args:
            folder_id: Folder being emptied.
            parent_id: Where its notes go.
            now: Change time recorded on the moved notes.
        """

        await self.session.execute(
            update(Note)
            .where(Note.folder_id == folder_id)
            .values(folder_id=parent_id, updated_at=now)
            .execution_options(synchronize_session=False)
        )
