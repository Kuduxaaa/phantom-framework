"""
API representations of files and revisions.
"""

import hashlib

from dataclasses import dataclass
from typing import Optional, Tuple

from app.core.files import TEXT_KINDS
from app.models import FileRevision, NoteRevision, ResearchFile
from app.schemas.files import FileRead, FileRevisionRead


@dataclass(frozen=True)
class NoteFacts:
    """
    What a note-backed file takes from its note.

    Attributes:
        pinned: The note is pinned.
        tag_ids: The note's tags.
    """

    pinned:  bool
    tag_ids: Tuple[int, ...]


def sha256_text(text: str) -> str:
    """
    The SHA-256 of text as UTF-8.
    """

    return hashlib.sha256(text.encode('utf-8')).hexdigest()


def state_of(file: ResearchFile) -> str:
    """
    `trashed`, `archived` or `active`.
    """

    if file.trashed_at is not None:
        return 'trashed'

    return 'archived' if file.archived_at is not None else 'active'


def file_read(file: ResearchFile, note: Optional[NoteFacts] = None) -> FileRead:
    """
    A file's metadata; a note-backed file shows its note's pin and tags.
    """

    return FileRead(
        id               = file.id,
        folder_id        = file.folder_id,
        note_id          = file.note_id,
        name             = file.name,
        extension        = file.extension,
        mime             = file.mime,
        kind             = file.kind,
        size             = file.size,
        sha256           = file.sha256,
        revision         = file.revision,
        version          = file.version,
        flags            = list(file.flags or []),
        quarantined      = file.quarantined,
        editable         = file.kind in TEXT_KINDS and not file.quarantined,
        state            = state_of(file),
        source           = file.source,
        origin           = file.origin,
        pinned           = note.pinned if note else file.pinned,
        tag_ids          = list(note.tag_ids) if note else file.tag_ids,
        actor            = file.actor,
        agent_id         = file.agent_id,
        creator          = file.creator,
        creator_agent_id = file.creator_agent_id,
        archived_at      = file.archived_at,
        trashed_at       = file.trashed_at,
        created_at       = file.created_at,
        updated_at       = file.updated_at,
    )


def revision_read(revision: FileRevision, current: int) -> FileRevisionRead:
    """
    A stored revision.
    """

    return FileRevisionRead(
        id         = revision.id,
        file_id    = revision.file_id,
        number     = revision.number,
        size       = revision.size,
        sha256     = revision.sha256,
        mime       = revision.mime,
        message    = revision.message,
        actor      = revision.actor,
        agent_id   = revision.agent_id,
        current    = revision.number == current,
        created_at = revision.created_at,
    )


def note_revision_read(revision: NoteRevision, file: ResearchFile, number: int, current: bool, body: Optional[str] = None) -> FileRevisionRead:
    """
    A note revision shown as a revision of the file it backs.
    """

    return FileRevisionRead(
        id            = revision.id,
        file_id       = file.id,
        number        = number,
        size          = revision.size,
        sha256        = sha256_text(body) if body is not None else None,
        mime          = 'text/markdown',
        actor         = revision.actor,
        current       = current,
        note_revision = True,
        created_at    = revision.updated_at or revision.created_at,
    )
