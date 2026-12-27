"""
Redacted copies of text files (`docs/design/file-attachments.md`) keep the
original with its revisions and checksum. A new file in the same folder
holds the text with
credentials masked by the same redactor exports use. The copy records
where it came from (`source = redacted`, `origin = file:<id>`), so the
evidence keeps both an untouched original and a masked copy.
"""

import re
from typing import Optional

from app.core.files import extension, name_key, stem
from app.core.files.limits import MAX_TEXT_BYTES
from app.core.redaction import redact_body, redact_json
from app.schemas.files import RedactedCopyRead
from app.services.files.content_service import FileContentService
from app.services.files.documents import note_sized
from app.services.files.records import single


class FileRedactedCopies(FileContentService):
    """
    Make redacted copies of text files.
    """

    async def redacted_name(self, folder_id: Optional[int], name: str) -> str:
        """
        `<name> (redacted).<ext>`, numbered when taken.
        """

        suffix = extension(name)
        base = f'{stem(name)} (redacted)'
        taken = await self.files.keys_in(folder_id)
        number = 1

        while True:
            label = base if number == 1 else f'{base} {number}'
            candidate = f'{label}.{name.rsplit(".", 1)[1]}' if suffix else label

            if name_key(candidate) not in taken:
                return candidate

            number += 1

    async def redacted_copy(self, file_id: int) -> RedactedCopyRead:
        """
        Copy a text file with its credentials masked; the original is not
        changed.

        Raises:
            NotFoundError: The file is not in the workspace.
            InvalidValueError: Not a text file, or too large to read.
            InvalidStateError: The stored bytes no longer match.
        """

        source = await self.owned(file_id)
        text = await self.whole_text(source)
        if source.mime == 'application/jsonl':
            lines = re.split(r'(\r?\n)', text)
            lines[::2] = [redact_json(line) for line in lines[::2]]
            masked = ''.join(lines)
        else:
            masked = redact_body(text, source.mime)
        name = await self.redacted_name(source.folder_id, source.name)
        origin = f'file:{source.id}'

        if source.note_id is not None or (extension(name) in ('md', 'markdown') and note_sized(masked)):
            created = await self.create_note_file(source.folder_id, name, masked, 'redacted', origin)
        else:
            data = masked.encode('utf-8')

            if len(data) > MAX_TEXT_BYTES:
                raise self.too_large(MAX_TEXT_BYTES, 'text')

            await self.ensure_room()

            received = await self.receive(single(data), len(data))
            created = await self.store(source.folder_id, name, received, 'redacted', origin=origin)

        return RedactedCopyRead(file=created, original_id=source.id, original_sha256=source.sha256, changed=masked != text)
