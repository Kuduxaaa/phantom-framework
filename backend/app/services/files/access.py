"""
Lookups, checks, attribution and events shared by the file services.

Everything is vault-scoped: a file, folder or tag of another vault is
reported exactly like one that does not exist. The writer is taken from
the authenticated principal (`app.core.agents.context`), never from the
request.
"""

from typing import Dict, Iterable, List, Optional, Sequence, Tuple

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import defer

from app.core.agents.context import current_principal
from app.core.events import EventBus
from app.core.exceptions import InvalidValueError, NotFoundError
from app.core.files import LocalStorage
from app.models import Note, Tag, VaultFile
from app.repositories import FileRevisionRepository, NoteFolderRepository, TagRepository, VaultFileRepository
from app.runtime.files import FileLimits, FilesRuntime
from app.schemas.files import FileRead
from app.services.base import BaseService
from app.services.files.views import NoteFacts, file_read
from app.services.vault_service import VaultService


EVENT = 'file.updated'

DELETED_EVENT = 'file.deleted'


def actor_identity() -> Tuple[str, Optional[int]]:
    """
    Who is writing: (`agent`, registry id) inside an agent call, else
    (`user`, None).
    """

    principal = current_principal()

    if principal is not None and principal.is_agent:
        return 'agent', principal.agent_id

    return 'user', None


class FileAccess(BaseService):
    """
    Repositories, ownership checks and events of the file services.

    Attributes:
        runtime: Storage and limits of the running workstation.
    """

    def __init__(self, session: AsyncSession, bus: EventBus, runtime: FilesRuntime):
        super().__init__(session, bus)

        self.runtime = runtime

    @property
    def storage(self) -> LocalStorage:
        """
        The managed storage.
        """

        return self.runtime.storage

    @property
    def limits(self) -> FileLimits:
        """
        Installation limits.
        """

        return self.runtime.limits

    @property
    def files(self) -> VaultFileRepository:
        """
        File repository bound to this unit of work.
        """

        return VaultFileRepository(self.session)

    @property
    def revisions(self) -> FileRevisionRepository:
        """
        Revision repository.
        """

        return FileRevisionRepository(self.session)

    async def vault(self, vault_id: int) -> None:
        """
        Require the vault of the route or tool call.

        Raises:
            NotFoundError: The vault does not exist.
        """

        await VaultService(self.session, self.bus).get(vault_id)

    async def owned(self, vault_id: int, file_id: int) -> VaultFile:
        """
        A file of a vault.

        Raises:
            NotFoundError: It does not exist or belongs to another vault.
        """

        file = await self.files.get(file_id)

        if file is None or file.vault_id != vault_id:
            raise NotFoundError('File', file_id)

        return file

    async def folder(self, vault_id: int, folder_id: Optional[int]) -> None:
        """
        Require a folder of the vault (None is the top level).

        Raises:
            NotFoundError: The folder is not one of the vault's.
        """

        if folder_id is None:
            return

        folder = await NoteFolderRepository(self.session).get(folder_id)

        if folder is None or folder.vault_id != vault_id:
            raise NotFoundError('Folder', folder_id)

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

    async def note_facts(self, files: Sequence[VaultFile]) -> Dict[int, NoteFacts]:
        """
        Pin and tags of the notes behind note-backed files, in one query.
        """

        ids = sorted({file.note_id for file in files if file.note_id is not None})

        if not ids:
            return {}

        result = await self.session.execute(select(Note).options(defer(Note.body)).where(Note.id.in_(ids)))

        return {note.id: NoteFacts(pinned=note.pinned, tag_ids=tuple(note.tag_ids)) for note in result.scalars().all()}

    async def reads(self, files: Sequence[VaultFile]) -> List[FileRead]:
        """
        Representations of several files.
        """

        facts = await self.note_facts(files)

        return [file_read(file, facts.get(file.note_id)) for file in files]

    async def read(self, file: VaultFile) -> FileRead:
        """
        The representation of one file.
        """

        return (await self.reads([file]))[0]

    async def changed(self, action: str, file: VaultFile) -> FileRead:
        """
        Announce a change to a file and return its representation.
        """

        read = await self.read(file)

        await self.announce(EVENT, {'action': action, 'file': read.model_dump(mode='json')}, vault_id=file.vault_id)

        return read

    async def gone(self, vault_id: int, ids: Iterable[int]) -> None:
        """
        Announce deleted files.
        """

        for file_id in ids:
            await self.announce(DELETED_EVENT, {'id': file_id, 'vault_id': vault_id}, vault_id=vault_id)

    async def release(self, vault_id: int, refs: Iterable[str]) -> None:
        """
        Remove stored contents no revision references any more; call
        after the change that dropped the references is committed.
        """

        unused = await self.revisions.unreferenced(vault_id, refs)

        if unused:
            self.storage.remove(unused, vault_id)

