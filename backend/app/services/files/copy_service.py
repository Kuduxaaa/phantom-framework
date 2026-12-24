"""
Copies of files. Stored content is referenced, never copied: the copy's
first revision points at the same content-addressed bytes. A note-backed
file is copied into a new note, since a note is one document.
"""

from typing import Optional

from app.core.files import clean_name, copy_name, extension, name_key
from app.models import ResearchFile
from app.schemas.files import FileDuplicate, FileRead
from app.services.files.access import actor_identity
from app.services.files.ingest import FileIngest
from app.services.files.records import revision_row
from app.services.notes.folder_service import TREE_LOCK
from app.services.notes.views import utcnow


class FileCopies(FileIngest):
    """
    Duplicate files.
    """

    async def duplicate(self, file_id: int, payload: FileDuplicate) -> FileRead:
        """
        Copy a file. Stored content is referenced, not copied; a note-backed
        file is copied into a new note.

        Raises:
            NotFoundError: The file or the folder is not found.
            ConflictError: The given name is taken.
        """

        source = await self.owned(file_id)
        folder_id = payload.folder_id if 'folder_id' in payload.model_fields_set else source.folder_id

        await self.folder(folder_id)

        name = clean_name(payload.name) if payload.name is not None else await self.copy_name(folder_id, source.name)
        origin = f'file:{source.id}'

        if source.note_id is not None:
            text = await self.text(source)

            return await self.create_note_file(folder_id, name, text, 'duplicate', origin)

        actor, agent_id = actor_identity()
        now = utcnow()

        async with TREE_LOCK:
            await self.ensure_free(folder_id, name)
            await self.ensure_room()

            copy = ResearchFile(
                folder_id        = folder_id,
                name             = name,
                name_key         = name_key(name),
                extension        = extension(name),
                mime             = source.mime,
                kind             = source.kind,
                size             = source.size,
                sha256           = source.sha256,
                storage_ref      = source.storage_ref,
                flags            = list(source.flags or []),
                quarantined      = source.quarantined,
                source           = 'duplicate',
                origin           = origin,
                actor            = actor,
                agent_id         = agent_id,
                creator          = actor,
                creator_agent_id = agent_id,
                created_at       = now,
                updated_at       = now,
                tags             = list(source.tags),
            )

            self.session.add(copy)

            await self.session.flush()

            self.session.add(revision_row(copy, actor, agent_id, now, f'Copy of file {source.id}'))

            await self.session.flush()
            await self.commit()

        return await self.changed('created', copy)

    async def copy_name(self, folder_id: Optional[int], name: str) -> str:
        """
        The first free copy name in a folder.
        """

        taken = await self.files.keys_in(folder_id)
        number = 1

        while name_key(copy_name(name, number)) in taken:
            number += 1

        return copy_name(name, number)
