"""
Note folder and revision schemas.
"""

from typing import Optional

from app.schemas.common import ReadSchema, Schema, UTCDateTime
from app.schemas.notes.fields import FolderName


class FolderCreate(Schema):
    """
    A new folder, at the top level or inside `parent_id`.
    """

    name:      FolderName
    parent_id: Optional[int] = None


class FolderUpdate(Schema):
    """
    Rename or move a folder; omitted fields are unchanged and
    `parent_id: null` moves it to the top level.
    """

    name:      Optional[FolderName] = None
    parent_id: Optional[int] = None


class FolderRead(ReadSchema):
    """
    A folder and how many active notes it holds directly.
    """

    id:         int
    parent_id:  Optional[int] = None
    name:       str
    note_count: int = 0
    created_at: Optional[UTCDateTime] = None
    updated_at: Optional[UTCDateTime] = None


class RevisionSummary(ReadSchema):
    """
    A saved state of a note without its body. `created_at` is when the
    revision began, `updated_at` its last coalesced save.
    """

    id:         int
    note_id:    int
    title:      str
    size:       int
    actor:      str
    created_at: UTCDateTime
    updated_at: UTCDateTime


class RevisionRead(RevisionSummary):
    """
    A revision with its body.
    """

    body: str
