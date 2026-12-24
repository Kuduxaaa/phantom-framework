"""
What leaves the file services when content is read: the download of a
file, and the rule of which files may be read as text.
"""

from dataclasses import dataclass
from typing import AsyncIterator, Tuple

from app.core.exceptions import InvalidValueError
from app.core.files import TEXT_KINDS
from app.models import ResearchFile


@dataclass(frozen=True)
class Download:
    """
    A file's content ready to stream.

    Attributes:
        chunks: The bytes, in pieces.
        name: File name for Content-Disposition.
        mime: Stored type.
        size: Bytes.
        sha256: Checksum of the bytes.
        inline: Served for display rather than saving.
        kind: The file's kind.
        flags: The file's type flags.
        quarantined: The file is quarantined.
    """

    chunks:      AsyncIterator[bytes]
    name:        str
    mime:        str
    size:        int
    sha256:      str
    inline:      bool
    kind:        str
    flags:       Tuple[str, ...]
    quarantined: bool

    @classmethod
    def of(cls, file: ResearchFile, chunks: AsyncIterator[bytes], mime: str, size: int, sha256: str, inline: bool) -> 'Download':
        """
        The download of some content of a file.
        """

        return cls(chunks, file.name, mime, size, sha256, inline, file.kind, tuple(file.flags or ()), file.quarantined)


def refuse_unreadable(file: ResearchFile) -> None:
    """
    Refuse to read a file as text unless it is text and not quarantined.

    Raises:
        InvalidValueError: Binary or quarantined content.
    """

    if file.quarantined:
        raise InvalidValueError('This file is quarantined (executable content); download it with acknowledge_risk', details={'reason': 'quarantined'})

    if file.kind not in TEXT_KINDS:
        raise InvalidValueError(f'This file is {file.kind} content, not text; it is never sent as text', details={'reason': 'binary', 'kind': file.kind})


async def chunks_of(data: bytes) -> AsyncIterator[bytes]:
    """
    Bytes already in memory, as a stream.
    """

    yield data
