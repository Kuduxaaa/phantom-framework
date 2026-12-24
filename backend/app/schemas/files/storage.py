"""
File revision and storage schemas.
"""

from typing import List, Optional

from app.schemas.common import ReadSchema, UTCDateTime


class FileRevisionRead(ReadSchema):
    """
    One revision of a file's content. For a note-backed file the
    revisions are the note's (`note_revision: true`, `number` counts them
    from the oldest kept, `sha256` is left out of lists).
    """

    id:            int
    file_id:       int
    number:        int
    size:          int
    sha256:        Optional[str] = None
    mime:          str
    message:       Optional[str] = None
    actor:         str
    agent_id:      Optional[int] = None
    current:       bool = False
    note_revision: bool = False
    created_at:    UTCDateTime


class FileBrief(ReadSchema):
    """
    A file named in the storage statistics.
    """

    id:        int
    name:      str
    folder_id: Optional[int] = None
    size:      int
    kind:      str


class StorageLimits(ReadSchema):
    """
    The installation's file limits.
    """

    max_file_bytes: int
    workspace_quota:    int
    revisions_kept: int
    revision_bytes: int
    max_text_bytes: int
    max_note_bytes: int


class StorageStats(ReadSchema):
    """
    File storage. `bytes` sums the current size of every
    file row; `stored_bytes` is what the workspace's contents take on disk
    (each distinct content once, all revisions included) and counts
    against `limits.workspace_quota`. Note-backed files keep their text in
    the note, not in file storage.
    """
    files:          int
    bytes:          int
    archived:       int
    archived_bytes: int
    trashed:        int
    trashed_bytes:  int
    note_backed:    int
    quarantined:    int
    revisions:      int
    revision_bytes: int
    stored_bytes:   int
    quota_left:     int
    largest:        List[FileBrief]
    limits:         StorageLimits


class FileVerify(ReadSchema):
    """
    An integrity check: the checksum recorded for the current content
    and the one computed from it now.
    """

    id:       int
    expected: str
    actual:   str
    ok:       bool
