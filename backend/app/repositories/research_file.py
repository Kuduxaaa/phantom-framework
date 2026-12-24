"""
Workspace file queries: filtered pages, name checks, the files that follow a
note, notes without a file, folder moves and storage totals.
"""

from datetime import datetime
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

from sqlalchemy import func, or_, select, update

from app.models import FileRevision, Note, ResearchFile
from app.repositories.base import BaseRepository
from app.repositories.file_query import FileFilter, filter_conditions, ordering


class ResearchFileRepository(BaseRepository[ResearchFile]):
    """
    Data access for workspace files.
    """

    model = ResearchFile

    async def search(self, criteria: FileFilter) -> Tuple[List[ResearchFile], int]:
        """
        One page of files and the number of matches.
        """

        conditions = filter_conditions(criteria)
        total = await self.count(*conditions)
        rows = await self.list(*conditions, order_by=ordering(criteria), offset=criteria.offset, limit=criteria.limit)

        return rows, total

    async def count_all(self) -> int:
        """
        Files of a workspace, trashed ones included.
        """

        return await self.count()

    async def keys_in(self, folder_id: Optional[int], exclude_id: Optional[int] = None) -> Set[str]:
        """
        Name keys of the files outside the trash in one folder.
        """

        query = select(ResearchFile.name_key).where(
            ResearchFile.trashed_at.is_(None),
            ResearchFile.folder_id.is_(None) if folder_id is None else ResearchFile.folder_id == folder_id,
        )

        if exclude_id is not None:
            query = query.where(ResearchFile.id != exclude_id)

        result = await self.session.execute(query)

        return set(result.scalars().all())

    async def for_note(self, note_id: int) -> List[ResearchFile]:
        """
        The files a note backs.
        """

        return await self.list(ResearchFile.note_id == note_id)

    async def follow_note(self, note: Note, sha256: str, actor: str, agent_id: Optional[int], now: datetime) -> List[Dict[str, Any]]:
        """
        Bring the files a note backs in step with it: size, checksum,
        folder and archive state. Restoring an archived note takes its
        file out of the trash too. Rows already in step are left alone,
        so calling this twice changes nothing more.

        Returns:
            {id, note_id, version} of every changed file.
        """

        values: Dict[str, Any] = {
            'size':        note.size,
            'sha256':      sha256,
            'folder_id':   note.folder_id,
            'archived_at': note.archived_at,
            'actor':       actor,
            'agent_id':    agent_id,
            'version':     ResearchFile.version + 1,
            'updated_at':  now,
        }

        differs = [
            ResearchFile.sha256 != sha256,
            ResearchFile.folder_id.is_distinct_from(note.folder_id),
            ResearchFile.archived_at.is_(None) if note.archived_at is not None else ResearchFile.archived_at.is_not(None),
        ]

        if note.archived_at is None:
            values['trashed_at'] = None
            differs.append(ResearchFile.trashed_at.is_not(None))

        result = await self.session.execute(
            update(ResearchFile)
            .where(ResearchFile.note_id == note.id, or_(*differs))
            .values(**values)
            .returning(ResearchFile.id, ResearchFile.version)
            .execution_options(synchronize_session=False)
        )

        return [{'id': row[0], 'note_id': note.id, 'version': row[1]} for row in result.all()]

    async def move_out_of(self, folder_id: int, parent_id: Optional[int], now: datetime) -> None:
        """
        Move every file of a folder to another folder (None: top level).
        """

        await self.session.execute(
            update(ResearchFile)
            .where(ResearchFile.folder_id == folder_id)
            .values(folder_id=parent_id, updated_at=now)
            .execution_options(synchronize_session=False)
        )

    async def trashed(self) -> List[ResearchFile]:
        """
        Files in a workspace's trash.
        """

        return await self.list(ResearchFile.trashed_at.is_not(None), order_by=(ResearchFile.id,))

    async def largest(self, limit: int) -> List[ResearchFile]:
        """
        A workspace's largest files outside the trash.
        """

        return await self.list(
            ResearchFile.trashed_at.is_(None),
            order_by = (ResearchFile.size.desc(), ResearchFile.id),
            limit    = limit,
        )

    async def totals(self) -> Dict[str, int]:
        """
        Counts and current sizes per state, plus note-backed and
        quarantined counts.
        """

        archived = ResearchFile.archived_at.is_not(None) & ResearchFile.trashed_at.is_(None)
        trashed = ResearchFile.trashed_at.is_not(None)

        result = await self.session.execute(
            select(
                func.count(),
                func.coalesce(func.sum(ResearchFile.size), 0),
                func.count().filter(archived),
                func.coalesce(func.sum(ResearchFile.size).filter(archived), 0),
                func.count().filter(trashed),
                func.coalesce(func.sum(ResearchFile.size).filter(trashed), 0),
                func.count().filter(ResearchFile.note_id.is_not(None)),
                func.count().filter(ResearchFile.quarantined.is_(True)),
            )
        )

        row = result.one()
        keys = ('files', 'bytes', 'archived', 'archived_bytes', 'trashed', 'trashed_bytes', 'note_backed', 'quarantined')

        return {key: int(value or 0) for key, value in zip(keys, row)}

    async def stored_bytes(self) -> int:
        """
        Bytes a workspace's contents take in storage: each distinct content
        once, whatever number of revisions and copies reference it.
        """

        distinct = (
            select(FileRevision.storage_ref, func.max(FileRevision.size).label('size'))
            .group_by(FileRevision.storage_ref)
            .subquery()
        )

        result = await self.session.execute(select(func.coalesce(func.sum(distinct.c.size), 0)))

        return int(result.scalar_one())

    async def of_ids(self, ids: Sequence[int]) -> List[ResearchFile]:
        """
        Files of a workspace by id; unknown ids are left out.
        """

        if not ids:
            return []

        return await self.list(ResearchFile.id.in_(sorted(set(ids))), order_by=(ResearchFile.id,))

    async def unbacked_notes(self, after_id: int, limit: int) -> List[Note]:
        """
        Notes that back no file yet, by id after a cursor.

        Args:
            after_id: Only notes with a greater id.
            limit: Most notes returned.
        """

        result = await self.session.execute(
            select(Note)
            .outerjoin(ResearchFile, ResearchFile.note_id == Note.id)
            .where(ResearchFile.id.is_(None), Note.id > after_id)
            .order_by(Note.id)
            .limit(limit)
        )

        return list(result.scalars().all())
