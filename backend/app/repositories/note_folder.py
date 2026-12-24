"""
Note folder queries.
"""

from typing import Dict, List, Optional

from sqlalchemy import func, select, update

from app.models import Note, NoteFolder
from app.repositories.base import BaseRepository


class NoteFolderRepository(BaseRepository[NoteFolder]):
    """
    Data access for note folders.
    """

    model = NoteFolder

    async def list_all(self) -> List[NoteFolder]:
        """
        A workspace's folders by name.
        """

        return await self.list(order_by=(func.lower(NoteFolder.name), NoteFolder.id))

    async def count_all(self) -> int:
        """
        Folders of a workspace.
        """

        return await self.count()

    async def name_taken(self, parent_id: Optional[int], name: str, exclude_id: Optional[int] = None) -> bool:
        """
        Whether a sibling already has this name (case-insensitive).
        """

        conditions = [
            NoteFolder.parent_id.is_(None) if parent_id is None else NoteFolder.parent_id == parent_id,
            func.lower(NoteFolder.name) == name.lower(),
        ]

        if exclude_id is not None:
            conditions.append(NoteFolder.id != exclude_id)

        return await self.count(*conditions) > 0

    async def note_counts(self) -> Dict[int, int]:
        """
        Active notes directly inside each folder of a workspace.
        """

        result = await self.session.execute(
            select(Note.folder_id, func.count())
            .where(Note.folder_id.is_not(None), Note.archived_at.is_(None))
            .group_by(Note.folder_id)
        )

        return {int(folder_id): int(count) for folder_id, count in result.all()}

    async def reparent_children(self, folder_id: int, parent_id: Optional[int]) -> None:
        """
        Move a folder's subfolders to another parent (None: top level).
        """

        await self.session.execute(
            update(NoteFolder)
            .where(NoteFolder.parent_id == folder_id)
            .values(parent_id=parent_id)
            .execution_options(synchronize_session=False)
        )
