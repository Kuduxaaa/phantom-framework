"""
Deleting files: the trash, restoring from it, and purging.

Deleting a file moves it to the trash, where it keeps its revisions and
can be restored. Purging removes a trashed file for good: its rows go,
and stored contents no other revision references are removed after the
commit. A note-backed file in the trash archives its note; purging it
deletes the note. Purging is a user action: agents can trash files with
`files.delete` but never purge them.
"""

from typing import Dict

from app.core.agents.context import in_agent_call, require
from app.core.agents.permissions import Action, Resource
from app.core.exceptions import InvalidStateError, PermissionDeniedError
from app.core.files import extension, name_key, stem
from app.models import ResearchFile
from app.schemas.files import FileRead
from app.services.files.access import actor_identity
from app.services.files.documents import NoteDocuments
from app.services.notes.folder_service import TREE_LOCK
from app.services.notes.note_service import NoteService
from app.services.notes.views import utcnow


def numbered(name: str, number: int) -> str:
    """
    `report (2).txt` for `report.txt` and 2.
    """

    suffix = extension(name)
    base = f'{stem(name)} ({number})'

    return f'{base}.{name.rsplit(".", 1)[1]}' if suffix else base


class FileLifecycle(NoteDocuments):
    """
    Trash, restore and purge.
    """

    async def trash(self, file_id: int) -> FileRead:
        """
        Move a file to the trash.

        Raises:
            InvalidStateError: It is already in the trash.
        """

        file = await self.owned(file_id)

        if file.trashed_at is not None:
            raise InvalidStateError('The file is already in the trash', details={'reason': 'trashed'})

        if file.note_id is not None:
            content, note = await self.archive_note(file, True, trashed=True)

            await self.commit()
            await content.changed('archived', note)
            await self.session.refresh(file)

            return await self.changed('trashed', file)

        self.touch(file)

        file.trashed_at = utcnow()

        await self.session.flush()
        await self.commit()

        return await self.changed('trashed', file)

    async def restore(self, file_id: int) -> FileRead:
        """
        Bring a file back from the trash; when its name has been taken in
        the meantime it comes back as `name (2)`.

        Raises:
            InvalidStateError: It is not in the trash.
        """

        file = await self.owned(file_id)

        if file.trashed_at is None:
            raise InvalidStateError('The file is not in the trash', details={'reason': 'not_trashed'})

        async with TREE_LOCK:
            taken = await self.files.keys_in(file.folder_id, exclude_id=file.id)
            number = 2
            name = file.name

            while name_key(name) in taken:
                name = numbered(file.name, number)
                number += 1

            file.name = name
            file.name_key = name_key(name)

            if file.note_id is not None:
                content, note = await self.archive_note(file, False, trashed=False)

                await self.commit()
                await content.changed('restored', note)
                await self.session.refresh(file)

                return await self.changed('restored', file)

            self.touch(file)

            file.trashed_at = None

            await self.session.flush()
            await self.commit()

        return await self.changed('restored', file)

    async def purge(self, file_id: int) -> None:
        """
        Delete a trashed file for good.

        Raises:
            PermissionDeniedError: Inside an agent call.
            InvalidStateError: The file is not in the trash.
        """

        if in_agent_call():
            raise PermissionDeniedError('Purging files is left to the user; agents move files to the trash')

        file = await self.owned(file_id)

        if file.trashed_at is None:
            raise InvalidStateError('Move the file to the trash before purging it', details={'reason': 'not_trashed'})

        await self.remove(file)

    async def empty_trash(self) -> Dict[str, int]:
        """
        Purge every file in a workspace's trash.

        Returns:
            {purged: count}.
        """

        if in_agent_call():
            raise PermissionDeniedError('Purging files is left to the user; agents move files to the trash')

        await self.workspace()

        trashed = await self.files.trashed()

        for file in trashed:
            await self.remove(file)

        return {'purged': len(trashed)}

    async def remove(self, file: ResearchFile) -> None:
        """
        Delete a file's rows (a note-backed file: its note), then release
        contents no longer referenced.
        """

        if file.note_id is not None:
            require(Resource.NOTES, Action.DELETE)

            await NoteService(self.session, self.bus).delete(file.note_id)

            return

        refs = await self.revisions.refs_of_files([file.id])

        await self.files.delete(file)
        await self.commit()
        await self.release(refs)
        await self.gone([file.id])

    @staticmethod
    def touch(file: ResearchFile) -> None:
        """
        Record a lifecycle change on a file: version, writer and time.
        """

        actor, agent_id = actor_identity()

        file.version = file.version + 1
        file.actor = actor
        file.agent_id = agent_id
        file.updated_at = utcnow()
