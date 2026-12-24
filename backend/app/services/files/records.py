"""
Small building blocks of the file services: revision rows and content
already in memory.
"""

from datetime import datetime
from typing import AsyncIterator, Optional

from app.models import FileRevision, ResearchFile


def revision_row(file: ResearchFile, actor: str, agent_id: Optional[int], now: datetime, message: Optional[str] = None) -> FileRevision:
    """
    The revision row of a file's current content.
    """

    return FileRevision(
        file_id     = file.id,
        number      = file.revision,
        size        = file.size,
        sha256      = file.sha256,
        storage_ref = file.storage_ref,
        mime        = file.mime,
        message     = message,
        actor       = actor,
        agent_id    = agent_id,
        created_at  = now,
    )


def decoded(data: bytes) -> Optional[str]:
    """
    UTF-8 text without a byte order mark, or None when it is not UTF-8.
    """

    try:
        return data.decode('utf-8-sig')

    except UnicodeDecodeError:
        return None


async def single(data: bytes) -> AsyncIterator[bytes]:
    """
    Content already in memory as one piece.
    """

    yield data
