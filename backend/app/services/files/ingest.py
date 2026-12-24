"""
New files: uploads (streamed, bounded) and text created in place.

Content is received into the storage's temporary area while it arrives,
stopping at the smaller of the file limit and what is left of the
workspace's quota; nothing over a limit is ever kept. Its type comes from
the bytes (`app.core.files.sniff`). Markdown of at most 1 MiB of UTF-8
becomes a research note (`documents`); everything else is placed in
the workspace's content-addressed storage and recorded as revision 1 in one
transaction. If that transaction fails, the placed content is removed
unless another revision already referenced it.
"""

from typing import AsyncIterator, Optional, Sequence, Tuple

from app.core.exceptions import PayloadTooLargeError
from app.core.files import LimitExceeded, Received, classify, extension, name_key
from app.core.files.limits import MAX_TEXT_BYTES
from app.models import ResearchFile
from app.schemas.files import FileCreate, FileRead
from app.services.files.access import actor_identity
from app.services.files.documents import NoteDocuments, note_sized
from app.services.files.records import decoded, revision_row, single
from app.services.notes.folder_service import TREE_LOCK
from app.services.notes.views import utcnow


class FileIngest(NoteDocuments):
    """
    Upload and create files.
    """

    async def budget(self) -> Tuple[int, str]:
        """
        The most bytes one new content may take in a workspace, and which
        limit sets it (`file` or `quota`).
        """

        left = max(0, self.limits.workspace_quota - await self.files.stored_bytes())

        if left < self.limits.max_file_bytes:
            return left, 'quota'

        return self.limits.max_file_bytes, 'file'

    @staticmethod
    def too_large(limit: int, reason: str) -> PayloadTooLargeError:
        """
        The error of content over a limit.
        """

        if reason == 'quota':
            message = f'The workspace has {limit:,} bytes of file storage left'

        else:
            message = f'A file may hold at most {limit:,} bytes'

        return PayloadTooLargeError(message, details={'limit': limit, 'reason': reason})

    async def receive(self, chunks: AsyncIterator[bytes], declared: Optional[int]) -> Received:
        """
        Receive content within the workspace's budget.

        Args:
            chunks: Content, in pieces.
            declared: Size announced up front (Content-Length), if any.

        Raises:
            PayloadTooLargeError: The content is or grows over the limit;
                nothing is kept.
        """

        limit, reason = await self.budget()

        if declared is not None and declared > limit:
            raise self.too_large(limit, reason)

        try:
            return await self.storage.receive(chunks, limit)

        except LimitExceeded:
            raise self.too_large(limit, reason) from None

    async def upload(
        self,
        name:      Optional[str],
        folder_id: Optional[int],
        chunks:    AsyncIterator[bytes],
        declared:  Optional[int] = None,
        path:      Optional[str] = None,
    ) -> FileRead:
        """
        Store an uploaded file.

        The name and folder are checked before any byte is read, and again
        when the file is recorded.

        Raises:
            NotFoundError: The workspace or folder is not found.
            InvalidValueError: An unsafe name or path.
            ConflictError: The name is taken in the folder.
            PayloadTooLargeError: The content is over a limit.
        """

        await self.workspace()

        folder_id, name = await self.place(folder_id, name, path)

        await self.ensure_free(folder_id, name)
        await self.ensure_room()

        received = await self.receive(chunks, declared)

        return await self.store(folder_id, name, received, 'upload', origin=name)

    async def create(self, payload: FileCreate) -> FileRead:
        """
        Create a text file (a note when it is Markdown that fits one).

        Raises:
            NotFoundError: The workspace or folder is not found.
            InvalidValueError: An unsafe name, or too much text.
            ConflictError: The name is taken in the folder.
        """

        await self.workspace()

        folder_id, name = await self.place(payload.folder_id, payload.name, payload.path)
        data = payload.text.encode('utf-8')

        if len(data) > MAX_TEXT_BYTES:
            raise self.too_large(MAX_TEXT_BYTES, 'text')

        if extension(name) in ('md', 'markdown') and note_sized(payload.text):
            return await self.create_note_file(folder_id, name, payload.text, 'created', pinned=payload.pinned, tag_ids=payload.tag_ids)

        await self.ensure_free(folder_id, name)
        await self.ensure_room()

        received = await self.receive(single(data), len(data))

        return await self.store(folder_id, name, received, 'created', pinned=payload.pinned, tag_ids=payload.tag_ids)

    async def store(
        self,
        folder_id: Optional[int],
        name:      str,
        received:  Received,
        source:    str,
        origin:    Optional[str] = None,
        pinned:    bool = False,
        tag_ids:   Sequence[int] = (),
    ) -> FileRead:
        """
        Record received content as a new file.

        Returns:
            The new file.
        """

        sniffed = classify(name, received.head)

        if sniffed.kind == 'markdown' and received.size <= MAX_TEXT_BYTES:
            text = decoded(await self.storage.received_bytes(received))

            if text is not None and note_sized(text):
                self.storage.discard(received)

                return await self.create_note_file(folder_id, name, text, source, origin, pinned, tag_ids)

        actor, agent_id = actor_identity()
        now = utcnow()
        tags = await self.workspace_tags(tag_ids)

        async with TREE_LOCK:
            try:
                await self.ensure_free(folder_id, name)

            except BaseException:
                self.storage.discard(received)
                raise

            ref = self.storage.place(received)

            try:
                file = ResearchFile(
                    folder_id        = folder_id,
                    name             = name,
                    name_key         = name_key(name),
                    extension        = extension(name),
                    mime             = sniffed.mime,
                    kind             = sniffed.kind,
                    size             = received.size,
                    sha256           = received.sha256,
                    storage_ref      = ref,
                    flags            = list(sniffed.flags),
                    quarantined      = sniffed.quarantined,
                    source           = source,
                    origin           = origin,
                    pinned           = pinned,
                    actor            = actor,
                    agent_id         = agent_id,
                    creator          = actor,
                    creator_agent_id = agent_id,
                    created_at       = now,
                    updated_at       = now,
                    tags             = tags,
                )

                self.session.add(file)

                await self.session.flush()

                self.session.add(revision_row(file, actor, agent_id, now))

                await self.session.flush()
                await self.commit()

            except BaseException:
                await self.session.rollback()
                await self.release([ref])
                raise

        return await self.changed('created', file)
