"""
Note folders: a tree, at most eight levels deep.

Changes to a workspace's tree run one at a time behind a per-workspace lock, so
two requests cannot both pass the sibling-name check and create the same
name. Phantom serves from one process; a multi-process deployment would
need a database constraint instead.
"""

import asyncio
from typing import Dict, List, Optional

from app.core.clock import utc_now
from app.core.exceptions import ConflictError, InvalidValueError
from app.core.notes.limits import MAX_FOLDER_DEPTH, MAX_FOLDERS_PER_WORKSPACE
from app.models import NoteFolder
from app.repositories import ResearchFileRepository
from app.schemas.notes import FolderCreate, FolderRead, FolderUpdate
from app.services.notes.access import FOLDER_EVENT, NoteAccess
from app.services.notes.views import folder_read


TREE_LOCK = asyncio.Lock()


class NoteFolderService(NoteAccess):
    """
    List, create, rename, move and delete folders.
    """

    async def tree(self) -> Dict[int, NoteFolder]:
        """
        Every folder of a workspace by id.
        """

        return {folder.id: folder for folder in await self.folders.list_all()}

    @staticmethod
    def descendants(tree: Dict[int, NoteFolder], folder_id: int) -> List[int]:
        """
        A folder and every folder below it.
        """

        found = [folder_id]
        index = 0

        while index < len(found):
            found.extend(folder.id for folder in tree.values() if folder.parent_id == found[index])
            index += 1

        return found

    @staticmethod
    def path(tree: Dict[int, NoteFolder], folder_id: Optional[int]) -> List[str]:
        """
        Folder names from the top level down to a folder.
        """

        names: List[str] = []

        while folder_id is not None and folder_id in tree and len(names) <= MAX_FOLDER_DEPTH:
            names.insert(0, tree[folder_id].name)
            folder_id = tree[folder_id].parent_id

        return names

    def height(self, tree: Dict[int, NoteFolder], folder_id: int) -> int:
        """
        Levels a folder's subtree spans, itself included.
        """

        children = [folder.id for folder in tree.values() if folder.parent_id == folder_id]

        return 1 + max((self.height(tree, child) for child in children), default=0)

    async def list(self) -> List[FolderRead]:
        """
        A workspace's folders by name, each with its direct note count.
        """

        await self.workspace()

        counts = await self.folders.note_counts()

        return [folder_read(folder, counts.get(folder.id, 0)) for folder in (await self.tree()).values()]

    async def place(self, name: str, parent_id: Optional[int], levels: int, exclude_id: Optional[int] = None) -> None:
        """
        Check that a folder spanning `levels` levels may sit in a parent
        under a name.

        Raises:
            NotFoundError: The parent is not a folder of the workspace.
            InvalidValueError: The tree would be too deep.
            ConflictError: A sibling has the name.
        """

        tree = await self.tree()

        if parent_id is not None:
            await self.folder(parent_id)

        depth = len(self.path(tree, parent_id)) + levels

        if depth > MAX_FOLDER_DEPTH:
            raise InvalidValueError(
                f'Folders nest at most {MAX_FOLDER_DEPTH} levels deep',
                details = {'field': 'parent_id', 'limit': MAX_FOLDER_DEPTH},
            )

        if await self.folders.name_taken(parent_id, name, exclude_id):
            raise ConflictError(f'A folder named "{name}" already exists here', details={'field': 'name'})

    async def create(self, payload: FolderCreate) -> FolderRead:
        """
        Create a folder.

        Raises:
            InvalidValueError: The workspace has the most folders allowed.
        """

        async with TREE_LOCK:
            await self.workspace()

            if await self.folders.count_all() >= MAX_FOLDERS_PER_WORKSPACE:
                raise InvalidValueError(
                    f'A workspace may keep at most {MAX_FOLDERS_PER_WORKSPACE} note folders',
                    details = {'limit': MAX_FOLDERS_PER_WORKSPACE},
                )

            await self.place(payload.name, payload.parent_id, 1)

            now = utc_now()
            folder = await self.folders.add(NoteFolder(parent_id=payload.parent_id, name=payload.name, created_at=now, updated_at=now))

            await self.commit()

            return await self.announce_folder('created', folder)

    async def update(self, folder_id: int, payload: FolderUpdate) -> FolderRead:
        """
        Rename a folder or move it (with everything inside it).

        Raises:
            InvalidValueError: The folder would sit inside itself, or the
                tree would be too deep.
        """

        async with TREE_LOCK:
            folder = await self.folder(folder_id)
            tree = await self.tree()
            sent = payload.model_fields_set
            parent_id = payload.parent_id if 'parent_id' in sent else folder.parent_id
            name = payload.name or folder.name

            if parent_id is not None and parent_id in self.descendants(tree, folder.id):
                raise InvalidValueError('A folder cannot move inside itself', details={'field': 'parent_id'})

            await self.place(name, parent_id, self.height(tree, folder.id), exclude_id=folder.id)

            folder = await self.folders.update(folder, {'name': name, 'parent_id': parent_id, 'updated_at': utc_now()})

            await self.commit()

            return await self.announce_folder('updated', folder)

    async def delete(self, folder_id: int) -> None:
        """
        Delete a folder; its notes, files and subfolders move to its
        parent.

        Raises:
            ConflictError: A subfolder's or file's name is taken in the
                parent.
        """

        async with TREE_LOCK:
            folder = await self.folder(folder_id)
            tree = await self.tree()
            siblings = {item.name.lower() for item in tree.values() if item.parent_id == folder.parent_id and item.id != folder.id}
            clashes = [item.name for item in tree.values() if item.parent_id == folder.id and item.name.lower() in siblings]

            if clashes:
                raise ConflictError(
                    'Rename these subfolders first: the parent already has folders with their names',
                    details = {'field': 'name', 'names': clashes},
                )

            files = ResearchFileRepository(self.session)
            taken = await files.keys_in(folder.parent_id)
            moving = await files.keys_in(folder.id)

            if taken & moving:
                raise ConflictError(
                    'Rename these files first: the parent folder already has files with their names',
                    details = {'field': 'name', 'files': sorted(taken & moving)},
                )

            now = utc_now()

            await self.notes.move_out_of(folder.id, folder.parent_id, now)
            await files.move_out_of(folder.id, folder.parent_id, now)
            await self.folders.reparent_children(folder.id, folder.parent_id)
            await self.folders.delete(folder)
            await self.commit()

        await self.announce(FOLDER_EVENT, {'action': 'deleted', 'folder': {'id': folder_id}})

    async def announce_folder(self, action: str, folder: NoteFolder) -> FolderRead:
        """
        Announce a folder change and return the folder's representation.
        """

        counts = await self.folders.note_counts()
        read = folder_read(folder, counts.get(folder.id, 0))

        await self.announce(FOLDER_EVENT, {'action': action, 'folder': read.model_dump(mode='json')})

        return read
