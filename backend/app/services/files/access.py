"""
Lookups, checks, attribution and events shared by the file services.

The writer is taken from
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
from app.models import Note, Tag, ResearchFile
from app.repositories import FileRevisionRepository, NoteFolderRepository, TagRepository, ResearchFileRepository
from app.runtime.files import FileLimits, FilesRuntime
from app.schemas.files import FileRead
from app.services.base import BaseService
from app.services.files.views import NoteFacts, file_read
from app.services.workspace_service import WorkspaceService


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
    def files(self) -> ResearchFileRepository:
        """
        File repository bound to this unit of work.
        """

        return ResearchFileRepository(self.session)

    @property
    def revisions(self) -> FileRevisionRepository:
        """
        Revision repository.
        """

        return FileRevisionRepository(self.session)

    async def workspace(self) -> None:
        """
        Require the workspace of the route or tool call.

        Raises:
            NotFoundError: The workspace does not exist.
        """

        await WorkspaceService(self.session, self.bus).get()

    async def owned(self, file_id: int) -> ResearchFile:
        """
        A file of a workspace.

        Raises:
            NotFoundError: It does not exist.
        """

        file = await self.files.get(file_id)

        if file is None:
            raise NotFoundError('File', file_id)

        return file

    async def folder(self, folder_id: Optional[int]) -> None:
        """
        Require a folder of the workspace (None is the top level).

        Raises:
            NotFoundError: The folder is not one of the workspace's.
        """

        if folder_id is None:
            return

        folder = await NoteFolderRepository(self.session).get(folder_id)

        if folder is None:
            raise NotFoundError('Folder', folder_id)

    async def workspace_tags(self, tag_ids: Iterable[int]) -> List[Tag]:
        """
        Resolve tag ids that must all belong to the workspace, in order.

        Raises:
            InvalidValueError: A tag does not exist in this workspace.
        """

        requested = list(dict.fromkeys(tag_ids))
        found = {tag.id: tag for tag in await TagRepository(self.session).of_workspace(requested)}
        missing = [tag_id for tag_id in requested if tag_id not in found]

        if missing:
            raise InvalidValueError('Unknown tags for this workspace', details={'field': 'tag_ids', 'tag_ids': missing})

        return [found[tag_id] for tag_id in requested]

    async def note_facts(self, files: Sequence[ResearchFile]) -> Dict[int, NoteFacts]:
        """
        Pin and tags of the notes behind note-backed files, in one query.
        """

        ids = sorted({file.note_id for file in files if file.note_id is not None})

        if not ids:
            return {}

        result = await self.session.execute(select(Note).options(defer(Note.body)).where(Note.id.in_(ids)))

        return {note.id: NoteFacts(pinned=note.pinned, tag_ids=tuple(note.tag_ids)) for note in result.scalars().all()}

    async def reads(self, files: Sequence[ResearchFile]) -> List[FileRead]:
        """
        Representations of several files.
        """

        facts = await self.note_facts(files)

        return [file_read(file, facts.get(file.note_id)) for file in files]

    async def read(self, file: ResearchFile) -> FileRead:
        """
        The representation of one file.
        """

        return (await self.reads([file]))[0]

    async def changed(self, action: str, file: ResearchFile) -> FileRead:
        """
        Announce a change to a file and return its representation.
        """

        read = await self.read(file)

        await self.announce(EVENT, {'action': action, 'file': read.model_dump(mode='json')})

        return read

    async def gone(self, ids: Iterable[int]) -> None:
        """
        Announce deleted files.
        """

        for file_id in ids:
            await self.announce(DELETED_EVENT, {'id': file_id})

    async def release(self, refs: Iterable[str]) -> None:
        """
        Remove stored contents no revision references any more; call
        after the change that dropped the references is committed.
        """

        unused = await self.revisions.unreferenced(refs)

        if unused:
            self.storage.remove(unused)

