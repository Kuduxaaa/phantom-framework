"""
Lookups, checks and events shared by the note services.

Everything is vault-scoped: a note, folder or tag of another vault is
reported exactly like one that does not exist.

A note can back a Markdown file of the vault's file workspace
(`docs/files/markdown-notes.md`). Every save, move and archive keeps that
file row in step in the same transaction (`follow_files`), and
`changed` announces `file.updated` for it next to `note.updated`.
"""

import hashlib

from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

from sqlalchemy.ext.asyncio import AsyncSession

from app.core.agents.context import current_principal
from app.core.events import EventBus
from app.core.exceptions import InvalidValueError, NotFoundError
from app.core.redaction import in_agent_call
from app.models import Note, NoteFolder, Tag
from app.repositories import (
    NoteFolderRepository,
    NoteLinkRepository,
    NoteObjectRepository,
    NoteRepository,
    NoteRevisionRepository,
    TagRepository,
    VaultFileRepository,
)
from app.schemas.notes import NoteSummary
from app.services.base import BaseService
from app.services.notes.views import note_summary, utcnow
from app.services.vault_service import VaultService


EVENT = 'note.updated'

DELETED_EVENT = 'note.deleted'

FOLDER_EVENT = 'note.folder.updated'

FILE_EVENT = 'file.updated'

FILE_DELETED_EVENT = 'file.deleted'


def current_actor() -> str:
    """
    Who is writing: `agent` inside an MCP call, else `user`.
    """

    return 'agent' if in_agent_call() else 'user'


def current_agent_id() -> Optional[int]:
    """
    The agent writing inside an MCP or provider call, else None.
    """

    principal = current_principal()

    return principal.agent_id if principal is not None and principal.is_agent else None


class NoteAccess(BaseService):
    """
    Repositories, ownership checks and events of the note services.

    Attributes:
        followed: Files brought in step with a note in this unit of
            work, announced by `changed`.
    """

    def __init__(self, session: AsyncSession, bus: EventBus):
        super().__init__(session, bus)

        self.followed: List[Dict[str, Any]] = []

    @property
    def notes(self) -> NoteRepository:
        """
        Note repository bound to this unit of work.
        """

        return NoteRepository(self.session)

    @property
    def folders(self) -> NoteFolderRepository:
        """
        Folder repository.
        """

        return NoteFolderRepository(self.session)

    @property
    def revisions(self) -> NoteRevisionRepository:
        """
        Revision repository.
        """

        return NoteRevisionRepository(self.session)

    @property
    def links(self) -> NoteLinkRepository:
        """
        Reference repository.
        """

        return NoteLinkRepository(self.session)

    @property
    def objects(self) -> NoteObjectRepository:
        """
        Labels of referenced objects.
        """

        return NoteObjectRepository(self.session)

    async def vault(self, vault_id: int) -> None:
        """
        Require the vault of the route or tool call.

        Raises:
            NotFoundError: The vault does not exist.
        """

        await VaultService(self.session, self.bus).get(vault_id)

    async def owned(self, vault_id: int, note_id: int) -> Note:
        """
        A note of a vault.

        Raises:
            NotFoundError: It does not exist or belongs to another vault.
        """

        note = await self.notes.get(note_id)

        if note is None or note.vault_id != vault_id:
            raise NotFoundError('Note', note_id)

        return note

    async def folder(self, vault_id: int, folder_id: int) -> NoteFolder:
        """
        A folder of a vault.

        Raises:
            NotFoundError: It does not exist or belongs to another vault.
        """

        folder = await self.folders.get(folder_id)

        if folder is None or folder.vault_id != vault_id:
            raise NotFoundError('Note folder', folder_id)

        return folder

    async def vault_tags(self, vault_id: int, tag_ids: Iterable[int]) -> List[Tag]:
        """
        Resolve tag ids that must all belong to the vault, in order.

        Raises:
            InvalidValueError: A tag does not exist in this vault.
        """

        requested = list(dict.fromkeys(tag_ids))
        found = {tag.id: tag for tag in await TagRepository(self.session).of_vault(vault_id, requested)}
        missing = [tag_id for tag_id in requested if tag_id not in found]

        if missing:
            raise InvalidValueError('Unknown tags for this workspace', details={'field': 'tag_ids', 'tag_ids': missing})

        return [found[tag_id] for tag_id in requested]

    async def summaries(self, rows: Sequence[Tuple[Note, str]]) -> List[NoteSummary]:
        """
        Summaries of notes with their reference counts, in one extra query.

        Args:
            rows: (note, start of its body) pairs.

        Returns:
            Summaries in the same order.
        """

        counts = await self.links.counts([note.id for note, _ in rows])

        return [note_summary(note, head, counts.get(note.id, 0)) for note, head in rows]

    async def changed(self, action: str, note: Note) -> None:
        """
        Announce a change to a note: its summary without any body text.
        """

        summary = (await self.summaries([(note, '')]))[0].model_dump(mode='json', exclude={'excerpt'})

        await self.announce(EVENT, {'action': action, 'note': summary}, vault_id=note.vault_id)

        for file in self.followed:
            await self.announce(FILE_EVENT, {'action': 'note_changed', 'file': file}, vault_id=file['vault_id'])

        self.followed = []

    async def follow_files(self, note: Note) -> None:
        """
        Bring the files this note backs in step with it (size, checksum,
        folder, archive state, writer), in the caller's transaction.
        """

        principal = current_principal()
        agent = principal is not None and principal.is_agent
        checksum = hashlib.sha256(note.body.encode('utf-8')).hexdigest()

        self.followed += await VaultFileRepository(self.session).follow_note(
            note,
            checksum,
            'agent' if agent else 'user',
            principal.agent_id if agent else None,
            utcnow(),
        )

    async def backed_files(self, note_id: int) -> List[int]:
        """
        Ids of the files a note backs.
        """

        return [file.id for file in await VaultFileRepository(self.session).for_note(note_id)]

    async def files_gone(self, vault_id: int, ids: Iterable[int]) -> None:
        """
        Announce files deleted with their note.
        """

        for file_id in ids:
            await self.announce(FILE_DELETED_EVENT, {'id': file_id, 'vault_id': vault_id}, vault_id=vault_id)
