"""
File use cases: list and search, read metadata, rename, move, tag,
bookmark and archive (copies: `copy_service`).

A note-backed file's folder, pin and tags are its note's: moving the
file moves the note, and tagging it tags the note (with `notes.update`
for agents). Its name is its own: renaming the file does not retitle the
note.
"""

from typing import List, Optional

from app.core.agents.permissions import Action
from app.core.exceptions import InvalidStateError
from app.core.files import clean_name, extension, name_key
from app.core.files.limits import MAX_SEARCH_TERMS
from app.models import ResearchFile
from app.repositories import FileFilter, NoteFolderRepository
from app.schemas.files import FilePage, FileRead, FileUpdate
from app.services.files.access import actor_identity
from app.services.files.copy_service import FileCopies
from app.services.notes.folder_service import TREE_LOCK, NoteFolderService
from app.services.notes.views import utcnow


def search_terms(search: Optional[str]) -> List[str]:
    """
    Distinct case-folded search terms, at most eight.
    """

    return list(dict.fromkeys(name_key(search or '').split()))[:MAX_SEARCH_TERMS]


def refuse_trashed(file: ResearchFile) -> None:
    """
    Refuse to change a file in the trash.

    Raises:
        InvalidStateError: The file is trashed.
    """

    if file.trashed_at is not None:
        raise InvalidStateError('Restore the file from the trash before changing it', details={'reason': 'trashed'})


class FileService(FileCopies):
    """
    Files of a workspace.
    """

    async def list(
        self,
        criteria:  FileFilter,
        folder_id: Optional[int] = None,
        recursive: bool = False,
        search:    Optional[str] = None,
    ) -> FilePage:
        """
        One page of a workspace's files.

        Args:
            criteria: Filters, order and page (folders and terms are
                filled in).
            folder_id: Only files of this folder.
            recursive: Include the folder's subfolders.
            search: Words that must each appear in the name.

        Raises:
            NotFoundError: The workspace or the folder is not found.
        """

        await self.workspace()

        if folder_id is not None:
            await self.folder(folder_id)

            tree = {folder.id: folder for folder in await NoteFolderRepository(self.session).list_all()}
            criteria.folder_ids = NoteFolderService.descendants(tree, folder_id) if recursive else [folder_id]

        criteria.terms = search_terms(search)
        rows, total = await self.files.search(criteria)

        return FilePage(items=await self.reads(rows), total=total, offset=criteria.offset, limit=criteria.limit)

    async def get(self, file_id: int) -> FileRead:
        """
        One file's metadata.
        """

        return await self.read(await self.owned(file_id))

    async def update(self, file_id: int, payload: FileUpdate) -> FileRead:
        """
        Rename, move, tag or bookmark a file; omitted fields are
        unchanged.

        Raises:
            NotFoundError: The file or the folder is not found.
            ConflictError: The name is taken in the target folder.
            InvalidStateError: The file is in the trash.
        """

        file = await self.owned(file_id)
        sent = payload.model_fields_set

        refuse_trashed(file)

        name = clean_name(payload.name) if payload.name is not None else file.name
        folder_id = payload.folder_id if 'folder_id' in sent else file.folder_id
        note = None

        await self.folder(folder_id)

        if file.note_id is not None and ({'folder_id', 'pinned', 'tag_ids'} & sent):
            note = await self.note_of(file, Action.UPDATE)

        async with TREE_LOCK:
            await self.ensure_free(folder_id, name, exclude_id=file.id)

            target = note if note is not None else file
            actor, agent_id = actor_identity()
            now = utcnow()

            file.name = name
            file.name_key = name_key(name)
            file.folder_id = folder_id

            if file.note_id is None:
                file.extension = extension(name)

            if payload.pinned is not None:
                target.pinned = payload.pinned

            if 'tag_ids' in sent:
                target.tags = await self.workspace_tags(payload.tag_ids or [])

            if note is not None:
                note.folder_id = folder_id
                note.updated_at = now

            file.version = file.version + 1
            file.actor = actor
            file.agent_id = agent_id
            file.updated_at = now

            await self.session.flush()
            await self.commit()

        if note is not None:
            await self.content.changed('updated', note)

        return await self.changed('updated', file)

    async def archive(self, file_id: int, archived: bool) -> FileRead:
        """
        Archive a file (left out of default lists, still readable) or
        bring it back; a note-backed file archives its note.
        """

        file = await self.owned(file_id)

        refuse_trashed(file)

        if file.note_id is not None:
            content, note = await self.archive_note(file, archived)

            await self.commit()
            await content.changed('archived' if archived else 'restored', note)
            await self.session.refresh(file)

            return await self.read(file)

        actor, agent_id = actor_identity()
        now = utcnow()

        file.archived_at = now if archived else None
        file.version = file.version + 1
        file.actor = actor
        file.agent_id = agent_id
        file.updated_at = now

        await self.session.flush()
        await self.commit()

        return await self.changed('archived' if archived else 'unarchived', file)
