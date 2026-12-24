"""
File revisions: recording new content, retention, history and restore.

Every change to a stored file's content adds an immutable revision that
references content-addressed bytes, so restoring an old revision adds a
new one pointing at the same bytes and copies nothing. Retention keeps
the newest `FILES_REVISIONS_KEPT` revisions within
`FILES_REVISION_BYTES` per file (the newest always stays); contents no
revision references any more are removed after the commit.

A note-backed file's history is its note's revisions; their `number` is
the note revision id.
"""

from typing import List, Optional

from app.core.agents.context import require
from app.core.agents.permissions import Action, Resource
from app.core.exceptions import ConflictError, NotFoundError
from app.core.files import Received, classify
from app.core.files.limits import SNIFF_BYTES
from app.models import FileRevision, ResearchFile
from app.repositories import FileAttachmentRepository, NoteRevisionRepository
from app.schemas.files import FileRead, FileRevisionRead
from app.services.files.access import actor_identity
from app.services.files.ingest import FileIngest
from app.services.files.records import revision_row
from app.services.files.views import note_revision_read, revision_read
from app.services.notes.revision_service import NoteRevisionService
from app.services.notes.views import utcnow


def check_version(file: ResearchFile, expected: Optional[int]) -> None:
    """
    Refuse a change based on an older version of a file.

    Raises:
        ConflictError: Someone saved since `expected`.
    """

    if expected is not None and expected != file.version:
        raise ConflictError(
            f'This file changed since version {expected}; it is now at version {file.version}',
            details = {'field': 'expected_version', 'version': file.version, 'revision': file.revision},
        )


class FileRevisionService(FileIngest):
    """
    Revisions of a workspace's files.
    """

    async def record(self, file: ResearchFile, ref: str, size: int, sha256: str, head: bytes, message: Optional[str]) -> List[str]:
        """
        Make placed content the file's current content, as a new
        revision, in the caller's transaction.

        Returns:
            Storage references retention dropped, to release after the
            commit.
        """

        actor, agent_id = actor_identity()
        now = utcnow()
        sniffed = classify(file.name, head)

        file.storage_ref = ref
        file.size = size
        file.sha256 = sha256
        file.mime = sniffed.mime
        file.kind = sniffed.kind
        file.flags = list(sniffed.flags)
        file.quarantined = sniffed.quarantined
        file.revision = file.revision + 1
        file.version = file.version + 1
        file.actor = actor
        file.agent_id = agent_id
        file.updated_at = now

        self.session.add(revision_row(file, actor, agent_id, now, message))

        await self.session.flush()

        return await self.prune(file)

    async def save(self, file: ResearchFile, received: Received, message: Optional[str], action: str) -> FileRead:
        """
        Place received content and record it as the file's new revision.
        """

        ref = self.storage.place(received)

        try:
            dropped = await self.record(file, ref, received.size, received.sha256, received.head, message)

            await self.commit()

        except BaseException:
            await self.session.rollback()
            await self.release([ref])
            raise

        await self.release(dropped)

        return await self.changed(action, file)

    async def prune(self, file: ResearchFile) -> List[str]:
        """
        Drop the oldest revisions past the count or byte bound. A revision
        an attachment pins as evidence is never dropped and does not count
        toward the bounds.

        Returns:
            References the dropped revisions held.
        """

        kept = 0
        total = 0
        drop = []
        refs = []
        pinned = await self.revisions.ids_of(file.id, await FileAttachmentRepository(self.session).pinned(file.id))

        for revision_id, size, ref in await self.revisions.sizes(file.id):
            if revision_id in pinned:
                continue

            if drop or (kept and (kept >= self.limits.revisions_kept or total + size > self.limits.revision_bytes)):
                drop.append(revision_id)
                refs.append(ref)
                continue

            kept += 1
            total += size

        await self.revisions.delete_ids(drop)

        return refs

    async def history(self, file_id: int) -> List[FileRevisionRead]:
        """
        A file's revisions, newest first.
        """

        file = await self.owned(file_id)

        if file.note_id is None:
            return [revision_read(revision, file.revision) for revision in await self.revisions.history(file.id)]

        require(Resource.NOTES, Action.READ)

        rows = await NoteRevisionRepository(self.session).history(file.note_id)

        return [note_revision_read(row, file, row.id, index == 0) for index, row in enumerate(rows)]

    async def stored(self, file: ResearchFile, number: int) -> FileRevision:
        """
        One stored revision of a file.

        Raises:
            NotFoundError: The file has no such revision.
        """

        revision = await self.revisions.numbered(file.id, number) if file.note_id is None else None

        if revision is None:
            raise NotFoundError('File revision', number)

        return revision

    async def revision(self, file_id: int, number: int) -> FileRevisionRead:
        """
        One revision's metadata, with its checksum.

        Raises:
            NotFoundError: The file has no such revision.
        """

        file = await self.owned(file_id)

        if file.note_id is None:
            return revision_read(await self.stored(file, number), file.revision)

        require(Resource.NOTES, Action.READ)

        found = await NoteRevisionService(self.session, self.bus).revision(file.note_id, number)
        newest = (await NoteRevisionRepository(self.session).history(file.note_id))[0]

        return note_revision_read(found, file, found.id, found.id == newest.id, found.body)

    async def restore(self, file_id: int, number: int, expected: Optional[int] = None) -> FileRead:
        """
        Make a revision's content current again, as a new revision.

        Raises:
            NotFoundError: The file has no such revision.
            ConflictError: The file changed since `expected`.
        """

        file = await self.owned(file_id)

        check_version(file, expected)

        if file.note_id is not None:
            require(Resource.NOTES, Action.UPDATE)

            await NoteRevisionService(self.session, self.bus).restore(file.note_id, number)
            await self.session.refresh(file)

            return await self.read(file)

        revision = await self.stored(file, number)
        head = await self.storage.read(revision.storage_ref, 0, SNIFF_BYTES)
        dropped = await self.record(file, revision.storage_ref, revision.size, revision.sha256, head, f'Restored revision {number}')

        await self.commit()
        await self.release(dropped)

        return await self.changed('restored_revision', file)
