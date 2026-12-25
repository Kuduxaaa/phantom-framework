"""
The file every note backs (`docs/files/markdown-notes.md`).

A note is a Markdown document of the workspace's file workspace. A note made
in Files starts with its file; a note made in Notes (or by an agent's
note tool) gets its file in the same transaction, named after its title;
a note from before Phase G gets one from the backfill run at startup.
The file holds no bytes: the note's body stays the only content, and
nothing about the note (id, body, links, revisions, tags, folder) is
changed by giving it a file.

A workspace that already keeps the most files allowed gets no new file row;
its notes work as before and are picked up by a later start once there
is room.
"""

import hashlib
import re

from datetime import datetime
from typing import Any, Dict, List, Optional

from sqlalchemy.exc import OperationalError, ProgrammingError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.core.files import name_key, note_file_name
from app.core.files.limits import MAX_FILES_PER_WORKSPACE
from app.models import Note, ResearchFile
from app.repositories import ResearchFileRepository
from app.services.notes.folder_service import TREE_LOCK
from app.utils.logger import logger


BACKFILL_BATCH = 500

SOURCE = 'note'

UNTITLED = 'Untitled'

PLACEHOLDER = re.compile(rf'{UNTITLED}(?: \(\d+\))?\.md')


async def attach_file(session: AsyncSession, note: Note, agent_id: Optional[int] = None, now: Optional[datetime] = None) -> Optional[ResearchFile]:
    """
    Add the file row of a note that backs none, in the caller's
    transaction. Call it under the workspace's `tree_lock`, so two new names
    in one folder cannot collide.

    Args:
        session: The unit of work.
        note: A flushed note.
        agent_id: The agent that wrote the note, if one did.
        now: Time of the change; the note's own times when omitted.

    Returns:
        The new file, or None when the workspace keeps the most files allowed.
    """

    files = ResearchFileRepository(session)

    if await files.count_all() >= MAX_FILES_PER_WORKSPACE:
        logger.warning('Note %d has no file: the workspace keeps the most files allowed', note.id)

        return None

    name = note_file_name(note.title, await files.keys_in(note.folder_id))

    file = ResearchFile(
        folder_id        = note.folder_id,
        note_id          = note.id,
        name             = name,
        name_key         = name_key(name),
        extension        = 'md',
        mime             = 'text/markdown',
        kind             = 'markdown',
        size             = note.size,
        sha256           = hashlib.sha256(note.body.encode('utf-8')).hexdigest(),
        flags            = [],
        source           = SOURCE,
        pinned           = note.pinned,
        actor            = note.actor,
        agent_id         = agent_id,
        creator          = note.actor,
        creator_agent_id = agent_id,
        archived_at      = note.archived_at,
        created_at       = now or note.created_at,
        updated_at       = now or note.updated_at,
    )

    session.add(file)
    await session.flush()

    return file


async def name_after_title(session: AsyncSession, note: Note, now: datetime) -> List[Dict[str, Any]]:
    """
    Name the file of a note that has just got its first title after it,
    unless the user already renamed the file. Call it under `TREE_LOCK`.

    Returns:
        {id, note_id, version} of every renamed file.
    """

    files = ResearchFileRepository(session)
    renamed = []

    for file in await files.for_note(note.id):
        await session.refresh(file)

        if PLACEHOLDER.fullmatch(file.name) is None:
            continue

        file.name = note_file_name(note.title, await files.keys_in(file.folder_id, exclude_id=file.id))
        file.name_key = name_key(file.name)
        file.version += 1
        file.updated_at = now
        renamed.append({'id': file.id, 'note_id': note.id, 'version': file.version})

    await session.flush()

    return renamed


async def backfill_note_files(session_factory: async_sessionmaker[AsyncSession]) -> int:
    """
    Give every note that backs no file its file, never failing the
    startup. Safe to run again: notes with a file are never touched.

    Args:
        session_factory: Database session factory.

    Returns:
        How many files were added.
    """

    added = 0
    cursor = 0

    try:
        while True:
            async with session_factory() as session:
                notes = await ResearchFileRepository(session).unbacked_notes(cursor, BACKFILL_BATCH)

                if not notes:
                    break

                for note in notes:
                    async with TREE_LOCK:
                        added += int(await attach_file(session, note) is not None)

                await session.commit()

            cursor = notes[-1].id

    except (OperationalError, ProgrammingError) as error:
        logger.warning('Note files not backfilled (apply the files migration): %s', str(error).splitlines()[0])

        return added

    if added:
        logger.info('Gave %d notes their Markdown file', added)

    return added
