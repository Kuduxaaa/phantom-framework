"""
API representations of notes, folders and revisions, and the page
cursor.
"""

import base64
import binascii
import json

from datetime import datetime, timezone
from typing import Optional

from app.core.exceptions import InvalidValueError
from app.core.notes.text import excerpt
from app.models import Note, NoteFolder, NoteRevision
from app.repositories import NoteCursor
from app.schemas.notes import FolderRead, NoteSummary, RevisionRead, RevisionSummary


def utcnow() -> datetime:
    """
    The current time in UTC.
    """

    return datetime.now(timezone.utc)


def as_utc(value: datetime) -> datetime:
    """
    A stored time as an aware UTC datetime (SQLite drops the zone).
    """

    return value.replace(tzinfo=timezone.utc) if value.tzinfo is None else value.astimezone(timezone.utc)


def note_summary(note: Note, head: str, link_count: int = 0) -> NoteSummary:
    """
    A note without its body.

    Args:
        note: The note (its body need not be loaded).
        head: The start of the body, for the excerpt; '' for none.
        link_count: Distinct objects it references.

    Returns:
        The summary.
    """

    return NoteSummary(
        id          = note.id,
        folder_id   = note.folder_id,
        title       = note.title,
        excerpt     = excerpt(head),
        pinned      = note.pinned,
        template    = note.template,
        actor       = note.actor,
        tag_ids     = note.tag_ids,
        size        = note.size,
        tasks_total = note.tasks_total,
        tasks_done  = note.tasks_done,
        link_count  = link_count,
        created_at  = note.created_at,
        updated_at  = note.updated_at,
        archived_at = note.archived_at,
    )


def folder_read(folder: NoteFolder, note_count: int = 0) -> FolderRead:
    """
    A folder with its direct note count.
    """

    return FolderRead(
        id         = folder.id,
        parent_id  = folder.parent_id,
        name       = folder.name,
        note_count = note_count,
        created_at = folder.created_at,
        updated_at = folder.updated_at,
    )


def revision_summary(revision: NoteRevision) -> RevisionSummary:
    """
    A revision without its body.
    """

    return RevisionSummary(
        id         = revision.id,
        note_id    = revision.note_id,
        title      = revision.title,
        size       = revision.size,
        actor      = revision.actor,
        created_at = revision.created_at,
        updated_at = revision.updated_at,
    )


def revision_read(revision: NoteRevision) -> RevisionRead:
    """
    A revision with its body.
    """

    return RevisionRead(**revision_summary(revision).model_dump(), body=revision.body)


def encode_cursor(rank: int, note: Note) -> str:
    """
    The opaque cursor after a row.
    """

    raw = json.dumps([rank, note.updated_at.isoformat(), note.id], separators=(',', ':'))

    return base64.urlsafe_b64encode(raw.encode('ascii')).decode('ascii').rstrip('=')


def decode_cursor(value: Optional[str]) -> Optional[NoteCursor]:
    """
    Read a cursor sent back by a client.

    Raises:
        InvalidValueError: It is not a cursor this API made.
    """

    if not value:
        return None

    try:
        raw = base64.urlsafe_b64decode(value + '=' * (-len(value) % 4)).decode('ascii')
        rank, updated_at, note_id = json.loads(raw)

        return NoteCursor(rank=int(rank), updated_at=datetime.fromisoformat(updated_at), id=int(note_id))

    except (binascii.Error, UnicodeDecodeError, ValueError, TypeError) as error:
        raise InvalidValueError('The cursor is not valid; start again without it', details={'field': 'cursor'}) from error
