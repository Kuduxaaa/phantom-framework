"""
Storage statistics and folders of the file workspace.

Folders are the workspace's note folders: one tree for Notes and Files, so
the folder services of the notebook are reused as they are. Starter
folders are offered, never imposed.
"""

from typing import List, Optional

from app.core.files.limits import LARGEST_LISTED, MAX_TEXT_BYTES, STARTER_FOLDERS
from app.core.notes.limits import MAX_BODY_BYTES
from app.repositories import NoteFolderRepository
from app.schemas.files import FileBrief, StorageLimits, StorageStats
from app.schemas.notes import FolderCreate, FolderRead
from app.services.files.access import FileAccess
from app.services.notes.folder_service import NoteFolderService


class FileStorageService(FileAccess):
    """
    Statistics and folders.
    """

    async def stats(self) -> StorageStats:
        """
        File storage with the installation's limits.
        """

        await self.workspace()

        totals = await self.files.totals()
        revisions, revision_bytes = await self.revisions.totals()
        stored = await self.files.stored_bytes()
        largest = await self.files.largest(LARGEST_LISTED)

        return StorageStats(
            revisions      = revisions,
            revision_bytes = revision_bytes,
            stored_bytes   = stored,
            quota_left     = max(0, self.limits.workspace_quota - stored),
            largest        = [FileBrief(id=file.id, name=file.name, folder_id=file.folder_id, size=file.size, kind=file.kind) for file in largest],
            limits         = StorageLimits(
                max_file_bytes = self.limits.max_file_bytes,
                workspace_quota    = self.limits.workspace_quota,
                revisions_kept = self.limits.revisions_kept,
                revision_bytes = self.limits.revision_bytes,
                max_text_bytes = MAX_TEXT_BYTES,
                max_note_bytes = MAX_BODY_BYTES,
            ),
            **totals,
        )

    async def folders(self) -> List[FolderRead]:
        """
        The workspace's folder tree (shared with Notes).
        """

        return await NoteFolderService(self.session, self.bus).list()

    async def create_folder(self, name: str, parent_id: Optional[int]) -> FolderRead:
        """
        Create a folder of the shared tree.
        """

        return await NoteFolderService(self.session, self.bus).create(FolderCreate(name=name, parent_id=parent_id))

    async def starter_folders(self) -> List[FolderRead]:
        """
        Create whichever starter folders the top level does not have yet
        (Research, Evidence, Payloads, Notes, Reports, Scripts, Documents,
        Attachments).

        Returns:
            The folders created; empty when all exist.
        """

        await self.workspace()

        repository = NoteFolderRepository(self.session)
        created = []

        for name in STARTER_FOLDERS:
            if not await repository.name_taken(None, name):
                created.append(await self.create_folder(name, None))

        return created
