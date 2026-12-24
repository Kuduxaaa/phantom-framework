"""
File attachment schemas (`docs/design/file-attachments.md`).
"""

from typing import Annotated, Literal, Optional

from pydantic import StringConstraints

from app.core.files.limits import MAX_MESSAGE_CHARS
from app.schemas.common import ReadSchema, Schema, UTCDateTime


AttachmentKind = Literal['finding', 'report']

AttachmentNote = Annotated[str, StringConstraints(max_length=MAX_MESSAGE_CHARS, strip_whitespace=True)]


class AttachmentCreate(Schema):
    """
    Attach a file of the workspace to a finding or report.
    """

    file_id:   int
    kind:      AttachmentKind
    object_id: int
    note:      Optional[AttachmentNote] = None


class AttachmentUpdate(Schema):
    """
    Change an attachment's note, or pin the file's current revision.
    """

    note:  Optional[AttachmentNote] = None
    repin: bool = False


class AttachmentRead(ReadSchema):
    """
    One attachment: what the file was when attached (`name`, `size`,
    `sha256`, `mime`, the pinned `revision`) and how it is now.

    `file_exists` is false once the file is deleted for good; `changed`
    tells that the file's content differs from the pinned one;
    `file_name` and `file_state` are the file's current name and state.
    `object_label` names the finding or report.
    """

    id:           int
    file_id:      Optional[int]
    kind:         AttachmentKind
    object_id:    int
    object_label: Optional[str] = None
    revision:     Optional[int]
    name:         str
    size:         int
    sha256:       str
    mime:         str
    note:         Optional[str]
    actor:        Literal['user', 'agent']
    agent_id:     Optional[int]
    created_at:   UTCDateTime
    updated_at:   UTCDateTime
    file_exists:  bool
    file_name:    Optional[str] = None
    file_state:   Optional[Literal['active', 'archived', 'trashed']] = None
    changed:      bool = False
    app_version:  Optional[str] = None
