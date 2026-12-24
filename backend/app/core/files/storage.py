"""
Managed local storage of file contents (`docs/files/storage.md`).

Contents are content-addressed (`layout`): identical contents are stored
once.

Writes stream into `tmp/` while hashing and counting, stop at the limit,
are flushed to disk and then renamed into place (atomic on one
filesystem). Directories are private (0700) and files 0600 on POSIX.
"""

import asyncio
import contextlib
import hashlib
import os
import secrets

from dataclasses import dataclass
from pathlib import Path
from typing import AsyncIterator, BinaryIO, Iterable

from app.core.exceptions import NotFoundError
from app.core.files.layout import StorageLayout, reference
from app.core.files.limits import SNIFF_BYTES
from app.core.secure_files import PRIVATE_FILE_MODE, ensure_private_dir


CREATE_FLAGS = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_BINARY', 0)


class LimitExceeded(Exception):
    """
    Raised while receiving content that grows past its limit; nothing is
    kept.
    """

    def __init__(self, limit: int):
        super().__init__(f'Content exceeds {limit} bytes')

        self.limit = limit


@dataclass(frozen=True)
class Received:
    """
    Content received into the temporary area, not yet placed.

    Attributes:
        path: Temporary file.
        sha256: Hex checksum.
        size: Bytes.
        head: Leading bytes, for type detection.
    """

    path:   Path
    sha256: str
    size:   int
    head:   bytes


class LocalStorage(StorageLayout):
    """
    Content-addressed contents under one private root directory.
    """

    async def receive(self, chunks: AsyncIterator[bytes], limit: int) -> Received:
        """
        Stream content into the temporary area.

        Args:
            chunks: Content, in pieces.
            limit: Most bytes accepted.

        Returns:
            The received content.

        Raises:
            LimitExceeded: More than `limit` bytes arrived; the partial
                file is removed.
        """

        ensure_private_dir(self.tmp)

        path = self.tmp / secrets.token_hex(16)
        digest = hashlib.sha256()
        head = bytearray()
        size = 0
        descriptor = os.open(path, CREATE_FLAGS, PRIVATE_FILE_MODE)

        try:
            with os.fdopen(descriptor, 'wb') as handle:
                async for chunk in chunks:
                    if not chunk:
                        continue

                    size += len(chunk)

                    if size > limit:
                        raise LimitExceeded(limit)

                    digest.update(chunk)

                    if len(head) < SNIFF_BYTES:
                        head.extend(chunk[:SNIFF_BYTES - len(head)])

                    await asyncio.to_thread(handle.write, chunk)

                await asyncio.to_thread(flush, handle)

        except BaseException:
            remove_quietly(path)
            raise

        return Received(path=path, sha256=digest.hexdigest(), size=size, head=bytes(head))

    async def receive_bytes(self, data: bytes, limit: int) -> Received:
        """
        Receive content already in memory.
        """

        async def single() -> AsyncIterator[bytes]:
            """
            The content as one piece.
            """

            yield data

        return await self.receive(single(), limit)

    async def received_bytes(self, received: Received) -> bytes:
        """
        The whole of received content, for small text that becomes a note.
        """

        return await asyncio.to_thread(received.path.read_bytes)

    def place(self, received: Received) -> str:
        """
        Move received content into the workspace's objects; when the workspace
        already holds that checksum, the received copy is dropped.

        Returns:
            The storage reference.
        """

        target = self.object_path(received.sha256)

        ensure_private_dir(target.parent)

        if target.is_file() and not target.is_symlink() and target.stat().st_size == received.size:
            remove_quietly(received.path)

        else:
            os.replace(received.path, target)

        return reference(received.sha256)

    def adopt_older(self) -> int:
        """
        Move contents stored by earlier versions, one directory per
        workspace (`v<id>`), into the one content directory.

        Returns:
            How many contents were moved.
        """

        moved = 0

        for older in self.root.glob('v[0-9]*'):
            if not older.is_dir() or older.is_symlink():
                continue

            for path in (older / 'objects').glob('*/*'):
                target = self.object_path(path.name)
                target.parent.mkdir(parents=True, exist_ok=True)
                os.replace(path, target)
                moved += 1

            if (older / SECURE_MARKER).exists():
                self.content_dir().mkdir(parents=True, exist_ok=True)
                os.replace(older / SECURE_MARKER, self.content_dir() / SECURE_MARKER)

            for left in sorted(older.rglob('*'), reverse=True):
                if left.is_dir():
                    with contextlib.suppress(OSError):
                        left.rmdir()

            with contextlib.suppress(OSError):
                older.rmdir()

        return moved

    def discard(self, received: Received) -> None:
        """
        Drop received content that will not be placed.
        """

        remove_quietly(received.path)

    def secure(self) -> bool:
        """
        Whether the workspace's contents are overwritten before removal.
        """

        return (self.content_dir() / SECURE_MARKER).exists()

    def remove(self, refs: Iterable[str]) -> int:
        """
        Delete contents no row references any more.

        Returns:
            How many were removed.
        """

        removed = 0

        for ref in refs:
            try:
                path = self.resolve(ref)

            except NotFoundError:
                continue

            if path.is_file():
                (shred if self.secure() else remove_quietly)(path)
                removed += 1

        return removed



def flush(handle: BinaryIO) -> None:
    """
    Flush a file to disk.
    """

    handle.flush()
    os.fsync(handle.fileno())


SECURE_MARKER = '.secure-delete'
"""
A file in a workspace's directory asking that its contents be overwritten
before they are removed (the workspace's data policy sets it).
"""

CHUNK = 1024 * 1024


def shred(path: Path) -> None:
    """
    Overwrite a file with random bytes, flush it to disk, then remove it.
    On copy-on-write file systems and SSDs the old blocks may survive;
    disk encryption is the reliable protection there.
    """

    try:
        size = path.stat().st_size

        with open(path, 'r+b', buffering=0) as handle:
            written = 0

            while written < size:
                chunk = os.urandom(min(CHUNK, size - written))
                handle.write(chunk)
                written += len(chunk)

            os.fsync(handle.fileno())

    except OSError:
        pass

    remove_quietly(path)


def remove_quietly(path: Path) -> None:
    """
    Delete a file if it is there.
    """

    try:
        os.unlink(path)

    except OSError:
        pass
