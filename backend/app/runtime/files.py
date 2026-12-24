"""
The workspace file storage of a running workstation (`docs/files/storage.md`).

Holds the storage adapter and the installation's limits, and sweeps
incomplete uploads and orphaned contents before the API serves.
"""

import asyncio

from dataclasses import dataclass

from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.config import Settings
from app.core.events import EventBus
from app.core.files import LocalStorage, SweepReport, sweep
from app.repositories import FileRevisionRepository
from app.utils.logger import logger


@dataclass(frozen=True)
class FileLimits:
    """
    Installation limits of workspace files.

    Attributes:
        max_file_bytes: Largest content one upload or save may store.
        workspace_quota: Bytes of contents all files may keep.
        revisions_kept: Newest revisions kept per file.
        revision_bytes: Bytes the revisions of one file may keep.
    """

    max_file_bytes: int
    workspace_quota:    int
    revisions_kept: int
    revision_bytes: int

    @classmethod
    def from_settings(cls, settings: Settings) -> 'FileLimits':
        """
        The limits configured for this installation.
        """

        return cls(
            max_file_bytes = settings.FILES_MAX_BYTES,
            workspace_quota    = settings.FILES_WORKSPACE_QUOTA,
            revisions_kept = settings.FILES_REVISIONS_KEPT,
            revision_bytes = settings.FILES_REVISION_BYTES,
        )


class FilesRuntime:
    """
    Storage, limits and housekeeping of workspace files.

    Attributes:
        storage: The managed local storage.
        limits: Installation limits.
    """

    def __init__(self, settings: Settings, session_factory: async_sessionmaker[AsyncSession], bus: EventBus):
        self.storage = LocalStorage(settings.FILES_DIR)
        self.limits = FileLimits.from_settings(settings)
        self.session_factory = session_factory
        self.bus = bus

    async def start(self) -> SweepReport:
        """
        Take in contents of earlier versions, then sweep the storage.

        Returns:
            What the sweep removed.
        """

        async with self.session_factory() as session:
            referenced = await FileRevisionRepository(session).every_ref()

        moved = await asyncio.to_thread(self.storage.adopt_older)

        if moved:
            logger.info('File storage moved %d contents into one directory', moved)

        report = await asyncio.to_thread(sweep, self.storage, referenced)

        if report.tmp or report.objects:
            logger.info('File storage sweep removed %d incomplete uploads and %d orphaned contents', report.tmp, report.objects)

        return report

