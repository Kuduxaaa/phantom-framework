"""
Markdown files that are research notes (`docs/files/markdown-notes.md`).

A note-backed file has no stored bytes: the note's body is its content,
the note's revisions its history, the note's pin and tags its own. Every
operation here goes through the note services' own write path in the
same transaction, so links, revisions and the file row stay in step, and
each needs the matching notes grant on top of the files grant: a files
grant never reaches notes it was not given.
"""

from typing import Optional, Sequence, Tuple

from app.core.agents.context import require
from app.core.agents.permissions import Action, Resource
from app.core.exceptions import InvalidValueError
from app.core.files import name_key, stem
from app.core.notes.limits import MAX_BODY_BYTES, MAX_NOTES_PER_VAULT, MAX_TITLE_CHARS
from app.models import Note, VaultFile
from app.schemas.files import FileRead
from app.services.files.access import actor_identity
from app.services.files.placement import FilePlacement
from app.services.files.views import sha256_text
from app.services.notes.content import NoteContent
from app.services.notes.folder_service import tree_lock
from app.services.notes.views import utcnow


def title_of(name: str) -> str:
    """
    The note title a Markdown file name starts with.
    """

    return stem(name)[:MAX_TITLE_CHARS].strip() or 'Untitled'


def note_sized(text: str) -> bool:
    """
    Whether Markdown text fits in a note (1 MiB of UTF-8).
    """

    return len(text.encode('utf-8')) <= MAX_BODY_BYTES


class NoteDocuments(FilePlacement):
    """
    Create, read and write note-backed files.
    """

    @property
    def content(self) -> NoteContent:
        """
        The note write path bound to this unit of work.
        """

        return NoteContent(self.session, self.bus)

    async def note_of(self, file: VaultFile, action: Action) -> Note:
        """
        The note behind a file, after checking the notes grant.

        Raises:
            PermissionDeniedError: An agent without the notes grant.
        """

        require(Resource.NOTES, action, file.vault_id)

        return await self.content.owned(file.vault_id, file.note_id)

    async def create_note_file(
        self,
        vault_id:  int,
        folder_id: Optional[int],
        name:      str,
        text:      str,
        source:    str,
        origin:    Optional[str] = None,
        pinned:    bool = False,
        tag_ids:   Sequence[int] = (),
    ) -> FileRead:
        """
        Create a note and the Markdown file it backs, in one transaction.

        Raises:
            PermissionDeniedError: An agent without `notes.create`.
            InvalidValueError: Too many notes, or the text is too large.
            ConflictError: The name is taken in the folder.
        """

        require(Resource.NOTES, Action.CREATE, vault_id)

        content = self.content
        actor, agent_id = actor_identity()
        now = utcnow()

        if await content.notes.count_for_vault(vault_id) >= MAX_NOTES_PER_VAULT:
            raise InvalidValueError(f'A workspace may keep at most {MAX_NOTES_PER_VAULT:,} notes', details={'limit': MAX_NOTES_PER_VAULT})

        async with tree_lock(vault_id):
            await self.ensure_free(vault_id, folder_id, name)
            await self.ensure_room(vault_id)

            note = Note(
                vault_id   = vault_id,
                folder_id  = folder_id,
                pinned     = pinned,
                actor      = actor,
                created_at = now,
                updated_at = now,
                tags       = await self.vault_tags(vault_id, tag_ids),
            )

            await content.write(note, title_of(name), text, actor, now)

            file = VaultFile(
                vault_id         = vault_id,
                folder_id        = folder_id,
                note_id          = note.id,
                name             = name,
                name_key         = name_key(name),
                extension        = 'md',
                mime             = 'text/markdown',
                kind             = 'markdown',
                size             = note.size,
                sha256           = sha256_text(text),
                flags            = [],
                source           = source,
                origin           = origin,
                actor            = actor,
                agent_id         = agent_id,
                creator          = actor,
                creator_agent_id = agent_id,
                created_at       = now,
                updated_at       = now,
            )

            self.session.add(file)

            await self.session.flush()
            await self.commit()

        await content.changed('created', note)

        return await self.changed('created', file)

    async def text(self, file: VaultFile) -> str:
        """
        The Markdown of a note-backed file.

        Raises:
            PermissionDeniedError: An agent without `notes.read`.
        """

        return (await self.note_of(file, Action.READ)).body

    async def write(self, file: VaultFile, text: str) -> FileRead:
        """
        New Markdown for a note-backed file, through the note's save path
        (revision, references, file row).

        Raises:
            PermissionDeniedError: An agent without `notes.update`.
            InvalidValueError: The text is larger than a note may be.
        """

        note = await self.note_of(file, Action.UPDATE)
        content = self.content
        actor, _agent_id = actor_identity()
        now = utcnow()

        note.actor = actor
        note.updated_at = now

        await content.write(note, note.title, text, actor, now)
        await content.follow_files(note)
        await self.commit()
        await content.changed('updated', note)
        await self.session.refresh(file)

        return await self.read(file)

    async def archive_note(self, file: VaultFile, archived: bool, trashed: Optional[bool] = None) -> Tuple[NoteContent, Note]:
        """
        Archive or restore the note behind a file, and move the file in
        or out of the trash, in the caller's transaction.

        Returns:
            The note services and note, to announce the change with
            `changed` once the caller has committed.

        Raises:
            PermissionDeniedError: An agent without `notes.update`.
        """

        note = await self.note_of(file, Action.UPDATE)
        content = self.content
        now = utcnow()

        if trashed is not None:
            file.trashed_at = now if trashed else None

        note.archived_at = (note.archived_at or now) if archived else None
        note.actor = actor_identity()[0]
        note.updated_at = now

        await self.session.flush()
        await content.follow_files(note)

        return content, note
