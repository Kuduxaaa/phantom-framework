"""
Queries over files attached to findings and reports (`file_attachments`).
"""

from typing import Dict, List, Optional, Sequence, Set, Union

from sqlalchemy import Select, delete, func, select

from app.models import FileAttachment
from app.repositories.base import BaseRepository


class FileAttachmentRepository(BaseRepository[FileAttachment]):
    """
    Data access for file attachments.
    """

    model = FileAttachment

    async def of_object(self, kind: str, object_id: int) -> List[FileAttachment]:
        """
        The attachments of one object, newest first.
        """

        return await self.list(
            FileAttachment.object_kind == kind,
            FileAttachment.object_id == object_id,
            order_by = (FileAttachment.created_at.desc(), FileAttachment.id.desc()),
        )

    async def of_objects(self, kind: str, object_ids: Sequence[int]) -> Dict[int, List[FileAttachment]]:
        """
        The attachments of several objects of one kind, oldest first, by
        object id.
        """

        wanted = sorted(set(object_ids))

        if not wanted:
            return {}

        rows = await self.list(
            FileAttachment.object_kind == kind,
            FileAttachment.object_id.in_(wanted),
            order_by = (FileAttachment.created_at, FileAttachment.id),
        )
        found: Dict[int, List[FileAttachment]] = {}

        for row in rows:
            found.setdefault(row.object_id, []).append(row)

        return found

    async def of_file(self, file_id: int) -> List[FileAttachment]:
        """
        Where one file is attached, newest first.
        """

        return await self.list(FileAttachment.file_id == file_id, order_by=(FileAttachment.created_at.desc(), FileAttachment.id.desc()))

    async def find(self, file_id: int, kind: str, object_id: int) -> Optional[FileAttachment]:
        """
        The attachment of a file to an object, if there is one.
        """

        rows = await self.list(FileAttachment.file_id == file_id, FileAttachment.object_kind == kind, FileAttachment.object_id == object_id, limit=1)

        return rows[0] if rows else None

    async def pinned(self, file_id: int) -> Set[int]:
        """
        Revision numbers of a file that attachments pin.
        """

        result = await self.session.execute(
            select(FileAttachment.revision).where(FileAttachment.file_id == file_id, FileAttachment.revision.is_not(None))
        )

        return {int(number) for number in result.scalars().all()}

    async def counts(self, file_ids: Sequence[int]) -> Dict[int, int]:
        """
        How many objects each file is attached to.
        """

        if not file_ids:
            return {}

        result = await self.session.execute(
            select(FileAttachment.file_id, func.count())
            .where(FileAttachment.file_id.in_(list(file_ids)))
            .group_by(FileAttachment.file_id)
        )

        return {int(file_id): int(count) for file_id, count in result.all()}

    async def drop_objects(self, kind: str, object_ids: Union[Sequence[int], Select]) -> None:
        """
        Remove the attachments of objects being deleted.

        Args:
            kind: Object kind.
            object_ids: Ids, or a select of ids (a target's findings).
        """

        ids = object_ids if isinstance(object_ids, Select) else list(object_ids)

        await self.session.execute(
            delete(FileAttachment).where(
                FileAttachment.object_kind == kind,
                FileAttachment.object_id.in_(ids),
            )
        )
