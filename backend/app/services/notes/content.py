"""
Saving a note's title and body: bounds, facts read from the Markdown,
references and revisions, in the caller's unit of work.
"""

from datetime import datetime, timedelta

from app.core.clock import as_utc
from app.core.exceptions import InvalidValueError
from app.core.notes.limits import (
    MAX_BODY_BYTES,
    MAX_LINKS_PER_NOTE,
    MAX_REVISION_BYTES_PER_NOTE,
    MAX_REVISIONS_PER_NOTE,
    REVISION_WINDOW_SECONDS,
)
from app.core.notes.links import distinct_links
from app.core.notes.text import body_size, count_tasks
from app.models import Note, NoteRevision
from app.services.notes.access import NoteAccess


WINDOW = timedelta(seconds=REVISION_WINDOW_SECONDS)


def check_body(body: str) -> int:
    """
    Refuse a body over the byte bound.

    Returns:
        Its UTF-8 size.

    Raises:
        InvalidValueError: The body is larger than 1 MiB.
    """

    size = body_size(body)

    if size > MAX_BODY_BYTES:
        raise InvalidValueError(
            f'A note body may hold at most {MAX_BODY_BYTES:,} bytes of UTF-8 text',
            details = {'field': 'body', 'limit': MAX_BODY_BYTES, 'size': size},
        )

    return size


class NoteContent(NoteAccess):
    """
    Writes title and body with everything derived from them.
    """

    async def write(self, note: Note, title: str, body: str, actor: str, now: datetime, force: bool = False) -> bool:
        """
        Store a title and body on a note (new or persisted).

        Size and task counts are read from the body, the references
        replaced, and a revision recorded: a new one, or the newest one
        updated when the same actor saved within the revision window.
        Nothing but the note row changes when title and body are as
        stored, unless `force`.

        Args:
            note: The note; a transient one is added.
            title: New title.
            body: New body.
            actor: Writer recorded on the revision.
            now: Time of the save.
            force: Record a new revision even if nothing changed (restore).

        Returns:
            Whether the content changed.

        Raises:
            InvalidValueError: The body is too large or references too
                many objects.
        """

        size = check_body(body)
        pairs = distinct_links(body)

        if len(pairs) > MAX_LINKS_PER_NOTE:
            raise InvalidValueError(
                f'A note may reference at most {MAX_LINKS_PER_NOTE} distinct objects',
                details = {'field': 'body', 'limit': MAX_LINKS_PER_NOTE, 'links': len(pairs)},
            )

        new = note.id is None
        changed = new or title != note.title or body != note.body

        if not changed and not force:
            return False

        tasks = count_tasks(body)

        note.title = title
        note.body = body
        note.size = size
        note.tasks_total = tasks.total
        note.tasks_done = tasks.done

        if new:
            self.session.add(note)

        await self.session.flush()
        await self.links.replace(note, pairs)
        await self.record(note, actor, now, new or force)
        await self.follow_files(note)

        return True

    async def record(self, note: Note, actor: str, now: datetime, fresh: bool) -> None:
        """
        Record the note's content as a revision.

        Args:
            note: The saved note.
            actor: Writer.
            now: Time of the save.
            fresh: Always start a new revision.
        """

        latest = None if fresh else await self.revisions.latest(note.id)

        if latest is not None and latest.actor == actor and now - as_utc(latest.created_at) < WINDOW:
            latest.title = note.title
            latest.body = note.body
            latest.size = note.size
            latest.updated_at = now

            await self.session.flush()

            return

        self.session.add(NoteRevision(
            note_id    = note.id,
            title      = note.title,
            body       = note.body,
            size       = note.size,
            actor      = actor,
            created_at = now,
            updated_at = now,
        ))

        await self.session.flush()
        await self.prune(note.id)

    async def prune(self, note_id: int) -> None:
        """
        Drop the oldest revisions past the count or byte bound; the newest
        is always kept.
        """

        kept = 0
        total = 0
        drop = []

        for revision_id, size in await self.revisions.sizes(note_id):
            if drop or (kept and (kept >= MAX_REVISIONS_PER_NOTE or total + size > MAX_REVISION_BYTES_PER_NOTE)):
                drop.append(revision_id)
                continue

            kept += 1
            total += size

        await self.revisions.delete_ids(drop)
