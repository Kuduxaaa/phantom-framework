"""
Where stored contents live, and reading them back safely.

    <root>/tmp/<random>                      uploads being received
    <root>/content/objects/ab/<sha256>    immutable contents

A storage reference is `local:<sha256>`. It is produced only
by the storage and parsed back with a strict pattern, so neither a file
name nor a crafted reference can reach a path outside the
storage. A resolved path must also stay under the root after following
links, and symbolic links are never opened (`O_NOFOLLOW`).
"""

import asyncio
import hashlib
import os
import re

from pathlib import Path
from typing import AsyncIterator, BinaryIO, Optional

from app.core.exceptions import InvalidStateError, NotFoundError
from app.core.files.limits import CHUNK_BYTES


REFERENCE = re.compile(r'^local:(?P<sha>[0-9a-f]{64})$')

OPEN_FLAGS = os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_BINARY', 0)


def reference(sha256: str) -> str:
    """
    The storage reference of content.
    """

    return f'local:{sha256}'


class StorageLayout:
    """
    Paths of a storage root and checked reads from it.

    Attributes:
        root: Storage root.
    """

    def __init__(self, root: Path):
        self.root = Path(root)

    @property
    def tmp(self) -> Path:
        """
        Where content is received.
        """

        return self.root / 'tmp'

    def content_dir(self) -> Path:
        """
        The directory of the stored content.
        """

        return self.root / 'content'

    def object_path(self, sha256: str) -> Path:
        """
        Where content with a checksum lives.
        """

        return self.content_dir() / 'objects' / sha256[:2] / sha256

    def resolve(self, ref: str) -> Path:
        """
        The path of a reference in this storage.

        Raises:
            NotFoundError: The reference is malformed or leads outside the storage root.
        """

        match = REFERENCE.match(ref or '')

        if match is None:
            raise NotFoundError('File content', ref)

        path = self.object_path(match['sha'])
        root = os.path.realpath(self.root)

        if path.is_symlink() or not os.path.realpath(path).startswith(root + os.sep):
            raise NotFoundError('File content', ref)

        return path

    def open(self, ref: str) -> BinaryIO:
        """
        Open stored content for reading, never through a link.

        Raises:
            NotFoundError: The reference is refused.
            InvalidStateError: The content is missing from storage.
        """

        path = self.resolve(ref)

        try:
            return os.fdopen(os.open(path, OPEN_FLAGS), 'rb')

        except FileNotFoundError:
            raise InvalidStateError('The stored content of this file is missing', details={'reason': 'missing'}) from None

        except OSError:
            raise NotFoundError('File content', ref) from None

    async def read(self, ref: str, offset: int = 0, length: Optional[int] = None) -> bytes:
        """
        Bytes of stored content.

        Args:
            ref: Storage reference.
            offset: First byte.
            length: Most bytes; None for the rest.
        """

        def run() -> bytes:
            """
            Read in a worker thread.
            """

            with self.open(ref) as handle:
                handle.seek(offset)

                return handle.read() if length is None else handle.read(length)

        return await asyncio.to_thread(run)

    def stream(self, ref: str) -> AsyncIterator[bytes]:
        """
        Stored content in pieces, for downloads. The content is opened
        before anything is sent, so a refused or missing content fails
        the request instead of a response already under way.

        Raises:
            NotFoundError: The reference is refused.
            InvalidStateError: The content is missing from storage.
        """

        return pieces(self.open(ref))

    async def checksum(self, ref: str) -> str:
        """
        The SHA-256 of stored content as it is on disk now.
        """

        digest = hashlib.sha256()

        async for chunk in self.stream(ref):
            digest.update(chunk)

        return digest.hexdigest()


async def pieces(handle: BinaryIO) -> AsyncIterator[bytes]:
    """
    An open file's bytes in pieces; the file is closed at the end.
    """

    try:
        while True:
            chunk = await asyncio.to_thread(handle.read, CHUNK_BYTES)

            if not chunk:
                break

            yield chunk

    finally:
        handle.close()
