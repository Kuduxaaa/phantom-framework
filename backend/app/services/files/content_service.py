"""
File contents: bounded text reads, previews, downloads, integrity
checks, saving new text and replacing contents.

Nothing here executes, renders or unpacks content. Text is decoded as
UTF-8 (invalid bytes replaced) and sliced; binary previews are raw bytes
for a hex view; quarantined files are never read as text. Whole-file
text reads check the stored checksum first, so silently changed bytes on
disk are reported instead of served.
"""

import base64
import codecs
import hashlib

from typing import AsyncIterator, Callable, Optional

from app.core.exceptions import InvalidStateError, InvalidValueError
from app.core.files import INLINE_MIMES, TEXT_KINDS, classify
from app.core.files.limits import MAX_PREVIEW_BINARY_BYTES, MAX_PREVIEW_TEXT_BYTES, MAX_READ_TEXT_BYTES, MAX_TEXT_BYTES
from app.models import ResearchFile
from app.schemas.files import FilePreview, FileRead, FileTextRead, FileTextWrite, FileVerify
from app.services.files.documents import note_sized
from app.services.files.reading import Download, chunks_of, refuse_unreadable
from app.services.files.records import decoded, single
from app.services.files.revision_service import FileRevisionService, check_version
from app.services.files.views import sha256_text


class FileContentService(FileRevisionService):
    """
    Read and change file contents.
    """

    async def whole_text(self, file: ResearchFile) -> str:
        """
        The full text of a text file, checked against its checksum.

        Raises:
            InvalidValueError: Not text, quarantined, or too large.
            InvalidStateError: The stored bytes no longer match.
        """

        refuse_unreadable(file)

        if file.note_id is not None:
            return await self.text(file)

        if file.size > MAX_READ_TEXT_BYTES:
            raise InvalidValueError(f'Text files over {MAX_READ_TEXT_BYTES:,} bytes are downloaded, not read', details={'reason': 'too_large'})

        data = await self.storage.read(file.storage_ref)

        if hashlib.sha256(data).hexdigest() != file.sha256:
            raise InvalidStateError('The stored content no longer matches its checksum', details={'reason': 'integrity'})

        return data.decode('utf-8', errors='replace')

    async def read_text(self, file_id: int, offset: int, length: int, transform: Optional[Callable[[str], str]] = None) -> FileTextRead:
        """
        A slice of a text file, in characters.

        Args:
            transform: Applied to the whole text before slicing (redaction
                for agents, so a secret cannot be read past its masking by
                starting inside it); offsets then count the transformed
                text.
        """

        file = await self.owned(file_id)
        text = await self.whole_text(file)

        if transform is not None:
            text = transform(text)

        part = text[offset:offset + length]

        return FileTextRead(
            id          = file.id,
            name        = file.name,
            mime        = file.mime,
            version     = file.version,
            revision    = file.revision,
            note_id     = file.note_id,
            text        = part,
            offset      = offset,
            length      = len(part),
            total_chars = len(text),
            truncated   = offset + len(part) < len(text),
        )

    async def preview(self, file_id: int, offset: int = 0) -> FilePreview:
        """
        A bounded preview: the start of the text from a byte offset, or up
        to 64 KiB of raw bytes for a hex view.
        """

        file = await self.owned(file_id)
        text_kind = file.kind in TEXT_KINDS and not file.quarantined

        if file.note_id is not None:
            data = (await self.text(file)).encode('utf-8')[offset:offset + MAX_PREVIEW_TEXT_BYTES]

        else:
            data = await self.storage.read(file.storage_ref, offset, MAX_PREVIEW_TEXT_BYTES if text_kind else MAX_PREVIEW_BINARY_BYTES)

        values = {'id': file.id, 'kind': file.kind, 'mime': file.mime, 'size': file.size, 'offset': offset, 'length': len(data)}

        if text_kind:
            text = codecs.getincrementaldecoder('utf-8')(errors='replace').decode(data, final=False)

            return FilePreview(**values, encoding='utf-8', text=text, truncated=offset + len(data) < file.size)

        return FilePreview(**values, encoding='base64', data=base64.b64encode(data).decode('ascii'), truncated=offset + len(data) < file.size)

    async def download(self, file_id: int, number: Optional[int], inline: bool, acknowledge: bool) -> Download:
        """
        A file's current content, or one revision's, to stream.

        Raises:
            InvalidStateError: A quarantined file without acknowledgement.
            InvalidValueError: Inline display of a type that is not safe
                to display.
        """

        file = await self.owned(file_id)

        if file.quarantined and not acknowledge:
            raise InvalidStateError('This file is quarantined (executable content); send acknowledge_risk=true to download it', details={'reason': 'quarantined'})

        if inline and not (file.kind in TEXT_KINDS or (file.mime in INLINE_MIMES and file.kind in ('image', 'pdf'))):
            raise InvalidValueError('Only images, PDF and text are displayed inline; download the file instead', details={'field': 'inline'})

        if file.note_id is not None:
            data = (await self.text(file)).encode('utf-8')

            return Download.of(file, chunks_of(data), file.mime, len(data), hashlib.sha256(data).hexdigest(), inline)

        if number is not None:
            revision = await self.stored(file, number)

            return Download.of(file, self.storage.stream(revision.storage_ref), revision.mime, revision.size, revision.sha256, inline)

        return Download.of(file, self.storage.stream(file.storage_ref), file.mime, file.size, file.sha256, inline)

    async def verify(self, file_id: int) -> FileVerify:
        """
        Recompute the checksum of a file's current content.
        """

        file = await self.owned(file_id)

        if file.note_id is not None:
            actual = sha256_text(await self.text(file))

        else:
            actual = await self.storage.checksum(file.storage_ref)

        return FileVerify(id=file.id, expected=file.sha256, actual=actual, ok=actual == file.sha256)

    async def write_text(self, file_id: int, payload: FileTextWrite) -> FileRead:
        """
        Save new text as a new revision.

        Raises:
            InvalidValueError: The file is not editable text, or the text
                is too large (a note-backed file: over 1 MiB).
            ConflictError: The file changed since `expected_version`.
        """

        file = await self.owned(file_id)

        refuse_unreadable(file)
        check_version(file, payload.expected_version)

        if file.trashed_at is not None:
            raise InvalidStateError('Restore the file from the trash before changing it', details={'reason': 'trashed'})

        if file.note_id is not None:
            return await self.write(file, payload.text)

        data = payload.text.encode('utf-8')

        if len(data) > MAX_TEXT_BYTES:
            raise self.too_large(MAX_TEXT_BYTES, 'text')

        received = await self.receive(single(data), len(data))

        return await self.save(file, received, payload.message, 'updated')

    async def replace(self, file_id: int, chunks: AsyncIterator[bytes], declared: Optional[int], expected: Optional[int], message: Optional[str]) -> FileRead:
        """
        Replace a file's content with uploaded bytes, as a new revision; a
        note-backed file takes them as its Markdown.

        Raises:
            InvalidValueError: Bytes for a note-backed file that are not
                UTF-8 or too large for a note.
            ConflictError: The file changed since `expected`.
        """

        file = await self.owned(file_id)

        check_version(file, expected)

        if file.trashed_at is not None:
            raise InvalidStateError('Restore the file from the trash before changing it', details={'reason': 'trashed'})

        received = await self.receive(chunks, declared)

        if file.note_id is None:
            return await self.save(file, received, message, 'updated')

        text = decoded(await self.storage.received_bytes(received))

        self.storage.discard(received)

        if text is None or not note_sized(text) or not classify(file.name, received.head).text:
            raise InvalidValueError('This file is a note: its content must be UTF-8 Markdown of at most 1 MiB', details={'reason': 'note'})

        return await self.write(file, text)
