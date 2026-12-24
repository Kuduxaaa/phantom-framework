"""
Note folders: a tree per vault, at most eight levels deep.

Changes to a vault's tree run one at a time behind a per-vault lock, so
two requests cannot both pass the sibling-name check and create the same
name. Phantom serves from one process; a multi-process deployment would
need a database constraint instead.
"""

import asyncio
from typing import Dict, List, Optional

from app.core.exceptions import ConflictError, InvalidValueError
from app.core.notes.limits import MAX_FOLDER_DEPTH, MAX_FOLDERS_PER_VAULT
from app.models import NoteFolder
from app.repositories import VaultFileRepository
from app.schemas.notes import FolderCreate, FolderRead, FolderUpdate
from app.services.notes.access import FOLDER_EVENT, NoteAccess
from app.services.notes.views import folder_read, utcnow


_TREE_LOCKS: Dict[int, asyncio.Lock] = {}


def tree_lock(vault_id: int) -> asyncio.Lock:
    """
    The lock that serialises folder changes in one vault.

    Args:
        vault_id: Owning vault.

    Returns:
        The vault's lock, created on first use.
    """

    return _TREE_LOCKS.setdefault(vault_id, asyncio.Lock())


class NoteFolderService(NoteAccess):
    """
    List, create, rename, move and delete folders.
    """

    async def tree(self, vault_id: int) -> Dict[int, NoteFolder]:
        """
        Every folder of a vault by id.
        """

        return {folder.id: folder for folder in await self.folders.list_for_vault(vault_id)}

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

    async def list(self, vault_id: int) -> List[FolderRead]:
        """
        A vault's folders by name, each with its direct note count.
        """

        await self.vault(vault_id)

        counts = await self.folders.note_counts(vault_id)

        return [folder_read(folder, counts.get(folder.id, 0)) for folder in (await self.tree(vault_id)).values()]

    async def place(self, vault_id: int, name: str, parent_id: Optional[int], levels: int, exclude_id: Optional[int] = None) -> None:
        """
        Check that a folder spanning `levels` levels may sit in a parent
        under a name.

        Raises:
            NotFoundError: The parent is not a folder of the vault.
            InvalidValueError: The tree would be too deep.
            ConflictError: A sibling has the name.
        """

        tree = await self.tree(vault_id)

        if parent_id is not None:
            await self.folder(vault_id, parent_id)

        depth = len(self.path(tree, parent_id)) + levels

        if depth > MAX_FOLDER_DEPTH:
            raise InvalidValueError(
                f'Folders nest at most {MAX_FOLDER_DEPTH} levels deep',
                details = {'field': 'parent_id', 'limit': MAX_FOLDER_DEPTH},
            )

        if await self.folders.name_taken(vault_id, parent_id, name, exclude_id):
            raise ConflictError(f'A folder named "{name}" already exists here', details={'field': 'name'})

    async def create(self, vault_id: int, payload: FolderCreate) -> FolderRead:
        """
        Create a folder.

        Raises:
            InvalidValueError: The vault has the most folders allowed.
        """

        async with tree_lock(vault_id):
            await self.vault(vault_id)

            if await self.folders.count_for_vault(vault_id) >= MAX_FOLDERS_PER_VAULT:
                raise InvalidValueError(
                    f'A workspace may keep at most {MAX_FOLDERS_PER_VAULT} note folders',
                    details = {'limit': MAX_FOLDERS_PER_VAULT},
                )

            await self.place(vault_id, payload.name, payload.parent_id, 1)

            now = utcnow()
            folder = await self.folders.add(NoteFolder(vault_id=vault_id, parent_id=payload.parent_id, name=payload.name, created_at=now, updated_at=now))

            await self.commit()

            return await self.announce_folder('created', folder)

    async def update(self, vault_id: int, folder_id: int, payload: FolderUpdate) -> FolderRead:
        """
        Rename a folder or move it (with everything inside it).

        Raises:
            InvalidValueError: The folder would sit inside itself, or the
                tree would be too deep.
        """

        async with tree_lock(vault_id):
            folder = await self.folder(vault_id, folder_id)
            tree = await self.tree(vault_id)
            sent = payload.model_fields_set
            parent_id = payload.parent_id if 'parent_id' in sent else folder.parent_id
            name = payload.name or folder.name

            if parent_id is not None and parent_id in self.descendants(tree, folder.id):
                raise InvalidValueError('A folder cannot move inside itself', details={'field': 'parent_id'})

            await self.place(vault_id, name, parent_id, self.height(tree, folder.id), exclude_id=folder.id)

            folder = await self.folders.update(folder, {'name': name, 'parent_id': parent_id, 'updated_at': utcnow()})

            await self.commit()

            return await self.announce_folder('updated', folder)

    async def delete(self, vault_id: int, folder_id: int) -> None:
        """
        Delete a folder; its notes, files and subfolders move to its
        parent.

        Raises:
            ConflictError: A subfolder's or file's name is taken in the
                parent.
        """

        async with tree_lock(vault_id):
            folder = await self.folder(vault_id, folder_id)
            tree = await self.tree(vault_id)
            siblings = {item.name.lower() for item in tree.values() if item.parent_id == folder.parent_id and item.id != folder.id}
            clashes = [item.name for item in tree.values() if item.parent_id == folder.id and item.name.lower() in siblings]

            if clashes:
                raise ConflictError(
                    'Rename these subfolders first: the parent already has folders with their names',
                    details = {'field': 'name', 'names': clashes},
                )

            files = VaultFileRepository(self.session)
            taken = await files.keys_in(vault_id, folder.parent_id)
            moving = await files.keys_in(vault_id, folder.id)

            if taken & moving:
                raise ConflictError(
                    'Rename these files first: the parent folder already has files with their names',
                    details = {'field': 'name', 'files': sorted(taken & moving)},
                )

            now = utcnow()

            await self.notes.move_out_of(folder.id, folder.parent_id, now)
            await files.move_out_of(folder.id, folder.parent_id, now)
            await self.folders.reparent_children(folder.id, folder.parent_id)
            await self.folders.delete(folder)
            await self.commit()

        await self.announce(FOLDER_EVENT, {'action': 'deleted', 'folder': {'id': folder_id, 'vault_id': vault_id}}, vault_id=vault_id)

    async def announce_folder(self, action: str, folder: NoteFolder) -> FolderRead:
        """
        Announce a folder change and return the folder's representation.
        """

        counts = await self.folders.note_counts(folder.vault_id)
        read = folder_read(folder, counts.get(folder.id, 0))

        await self.announce(FOLDER_EVENT, {'action': action, 'folder': read.model_dump(mode='json')}, vault_id=folder.vault_id)

        return read
