"""
File revision queries: history, retention and which stored contents are
still referenced.
"""

from typing import Iterable, List, Optional, Set, Tuple

from sqlalchemy import delete, func, select

from app.models import FileRevision
from app.repositories.base import BaseRepository


class FileRevisionRepository(BaseRepository[FileRevision]):
    """
    Data access for file revisions.
    """

    model = FileRevision

    async def history(self, file_id: int) -> List[FileRevision]:
        """
        A file's revisions, newest first.
        """

        return await self.list(FileRevision.file_id == file_id, order_by=(FileRevision.number.desc(),))

    async def numbered(self, file_id: int, number: int) -> Optional[FileRevision]:
        """
        One revision of a file by number.
        """

        rows = await self.list(FileRevision.file_id == file_id, FileRevision.number == number, limit=1)

        return rows[0] if rows else None

    async def sizes(self, file_id: int) -> List[Tuple[int, int, str]]:
        """
        (id, size, storage reference) of a file's revisions, newest first.
        """

        result = await self.session.execute(
            select(FileRevision.id, FileRevision.size, FileRevision.storage_ref)
            .where(FileRevision.file_id == file_id)
            .order_by(FileRevision.number.desc())
        )

        return [(int(row[0]), int(row[1]), row[2]) for row in result.all()]

    async def ids_of(self, file_id: int, numbers: Iterable[int]) -> Set[int]:
        """
        Ids of a file's revisions with the given numbers.
        """

        wanted = sorted(set(numbers))

        if not wanted:
            return set()

        result = await self.session.execute(
            select(FileRevision.id).where(FileRevision.file_id == file_id, FileRevision.number.in_(wanted))
        )

        return {int(revision_id) for revision_id in result.scalars().all()}

    async def refs_of_files(self, file_ids: Iterable[int]) -> Set[str]:
        """
        Storage references the revisions of some files hold.
        """

        ids = sorted(set(file_ids))

        if not ids:
            return set()

        result = await self.session.execute(select(FileRevision.storage_ref).where(FileRevision.file_id.in_(ids)).distinct())

        return set(result.scalars().all())

    async def unreferenced(self, refs: Iterable[str]) -> Set[str]:
        """
        Those of the given references no revision of the workspace holds.
        """

        wanted = set(refs)

        if not wanted:
            return set()

        result = await self.session.execute(
            select(FileRevision.storage_ref)
            .where(FileRevision.storage_ref.in_(sorted(wanted)))
            .distinct()
        )

        return wanted - set(result.scalars().all())

    async def every_ref(self) -> Set[str]:
        """
        Every storage reference held by any revision.
        """

        result = await self.session.execute(select(FileRevision.storage_ref).distinct())

        return set(result.scalars().all())

    async def delete_ids(self, ids: Iterable[int]) -> None:
        """
        Delete revisions by id.
        """

        chosen = sorted(set(ids))

        if chosen:
            await self.session.execute(delete(FileRevision).where(FileRevision.id.in_(chosen)))

    async def totals(self) -> Tuple[int, int]:
        """
        (revision count, bytes all revisions describe) of a workspace.
        """

        result = await self.session.execute(
            select(func.count(), func.coalesce(func.sum(FileRevision.size), 0))
        )

        count, size = result.one()

        return int(count), int(size)
