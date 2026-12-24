"""
Where a new or moved file goes: checked names, relative paths through
the shared folder tree, the per-folder name rule and the workspace's file
count.
"""

from typing import Optional, Tuple

from app.core.exceptions import ConflictError, InvalidValueError, NotFoundError
from app.core.files import clean_name, name_key, split_path
from app.core.files.limits import MAX_FILES_PER_WORKSPACE
from app.repositories import NoteFolderRepository
from app.services.files.access import FileAccess


class FilePlacement(FileAccess):
    """
    Placement checks of the file services.
    """

    async def place(self, folder_id: Optional[int], name: Optional[str], path: Optional[str]) -> Tuple[Optional[int], str]:
        """
        Where a new file goes: a checked name in a folder, or a relative
        path whose folders must exist (below `folder_id` when given).

        Returns:
            (folder id, name).

        Raises:
            InvalidValueError: Neither or both of name and path, or an
                unsafe name or path.
            NotFoundError: The folder or a folder of the path is missing.
        """

        if (name is None) == (path is None):
            raise InvalidValueError('Send either name or path', details={'field': 'name'})

        await self.folder(folder_id)

        if name is not None:
            return folder_id, clean_name(name)

        segments = split_path(path)
        folders = await NoteFolderRepository(self.session).list_all()
        current = folder_id

        for segment in segments[:-1]:
            current = next((item.id for item in folders if item.parent_id == current and name_key(item.name) == name_key(segment)), None)

            if current is None:
                raise NotFoundError('Folder', '/'.join(segments[:-1]))

        return current, segments[-1]

    async def ensure_free(self, folder_id: Optional[int], name: str, exclude_id: Optional[int] = None) -> None:
        """
        Refuse a name another file in the folder has (ignoring case).

        Raises:
            ConflictError: The name is taken.
        """

        if name_key(name) in await self.files.keys_in(folder_id, exclude_id):
            raise ConflictError(f'A file named "{name}" already exists here', details={'field': 'name'})

    async def ensure_room(self) -> None:
        """
        Refuse a new file in a workspace that has the most allowed.

        Raises:
            InvalidValueError: The workspace is full.
        """

        if await self.files.count_all() >= MAX_FILES_PER_WORKSPACE:
            raise InvalidValueError(f'A workspace may keep at most {MAX_FILES_PER_WORKSPACE:,} files', details={'limit': MAX_FILES_PER_WORKSPACE})
