"""
Note revisions: list, read and restore.
"""

from typing import List

from app.core.clock import utc_now
from app.core.exceptions import NotFoundError
from app.models import NoteRevision
from app.schemas.notes import NoteRead, RevisionRead, RevisionSummary
from app.services.notes.access import current_actor
from app.services.notes.note_service import NoteService
from app.services.notes.views import revision_read, revision_summary


class NoteRevisionService(NoteService):
    """
    The saved states of a note.
    """

    async def revision(self, note_id: int, revision_id: int) -> NoteRevision:
        """
        A revision of a note of a workspace.

        Raises:
            NotFoundError: The note or the revision is not found there.
        """

        note = await self.owned(note_id)
        revision = await self.revisions.get(revision_id)

        if revision is None or revision.note_id != note.id:
            raise NotFoundError('Note revision', revision_id)

        return revision

    async def history(self, note_id: int) -> List[RevisionSummary]:
        """
        A note's revisions, newest first, without bodies.
        """

        note = await self.owned(note_id)

        return [revision_summary(revision) for revision in await self.revisions.history(note.id)]

    async def read_revision(self, note_id: int, revision_id: int) -> RevisionRead:
        """
        One revision with its body.
        """

        return revision_read(await self.revision(note_id, revision_id))

    async def restore(self, note_id: int, revision_id: int) -> NoteRead:
        """
        Make a revision's title and body the note's again. The restore is
        recorded as a new revision, so it can be undone the same way.
        """

        revision = await self.revision(note_id, revision_id)
        note = await self.owned(note_id)
        now = utc_now()
        actor = current_actor()

        note.actor = actor
        note.updated_at = now

        await self.write(note, revision.title, revision.body, actor, now, force=True)
        await self.commit()
        await self.changed('restored_revision', note)

        return await self.read(note)
