"""
Workspace file schemas (`docs/files/index.md`).

Names and paths are checked by the service (`app.core.files.names`), not
here, so REST and MCP refuse them with the same message and field.
"""

from typing import Annotated, List, Literal, Optional

from pydantic import AfterValidator, BaseModel, Field, StringConstraints

from app.core.files.limits import MAX_MESSAGE_CHARS, MAX_NAME_INPUT_CHARS, MAX_TAGS_PER_FILE, MAX_TEXT_BYTES
from app.schemas.common import ReadSchema, Schema, UTCDateTime


def _unique(ids: List[int]) -> List[int]:
    """
    Drop repeated ids, keeping the first occurrence.
    """

    return list(dict.fromkeys(ids))


FileName = Annotated[str, StringConstraints(max_length=MAX_NAME_INPUT_CHARS)]

FilePath = Annotated[str, StringConstraints(max_length=MAX_NAME_INPUT_CHARS * 4)]

TextContent = Annotated[str, StringConstraints(max_length=MAX_TEXT_BYTES, strip_whitespace=False)]
"""
Text kept exactly as written; the UTF-8 byte bound is checked by the
service.
"""

RevisionMessage = Annotated[str, StringConstraints(max_length=MAX_MESSAGE_CHARS)]

FileTagIds = Annotated[List[int], Field(max_length=MAX_TAGS_PER_FILE), AfterValidator(_unique)]

FileState = Literal['active', 'archived', 'trashed']



FileKindName = Literal['markdown', 'text', 'image', 'pdf', 'archive', 'executable', 'binary']

ActorName = Literal['user', 'agent']

class FileCreate(Schema):
    """
    A new text file: `name` in `folder_id` (top level when omitted), or a
    relative `path` whose folders exist (inside `folder_id` when given).
    A Markdown file (`.md`) of at most 1 MiB is a research note.
    """

    name:      Optional[FileName] = None
    path:      Optional[FilePath] = None
    folder_id: Optional[int] = None
    text:      TextContent = ''
    pinned:    bool = False
    tag_ids:   FileTagIds = Field(default_factory=list)


class FileUpdate(Schema):
    """
    Rename, move, tag or bookmark a file; omitted fields are unchanged
    and `folder_id: null` moves it to the top level.
    """

    name:      Optional[FileName] = None
    folder_id: Optional[int] = None
    pinned:    Optional[bool] = None
    tag_ids:   Optional[FileTagIds] = None


class FileTextWrite(Schema):
    """
    New text for an editable file, saved as a new revision.
    `expected_version` refuses the save with 409 when someone else saved
    since that version.
    """

    text:             TextContent
    expected_version: Optional[int] = None
    message:          Optional[RevisionMessage] = None


class FileDuplicate(Schema):
    """
    A copy of a file, named `<name> copy` unless `name` is given, in the
    same folder unless `folder_id` is sent.
    """

    name:      Optional[FileName] = None
    folder_id: Optional[int] = None


class FileRead(ReadSchema):
    """
    A file's metadata. `editable` files take new text; `note_id` is set
    when the file is a research note (its content is the note's body);
    `state` is `active`, `archived` or `trashed`.
    """

    id:               int
    folder_id:        Optional[int] = None
    note_id:          Optional[int] = None
    name:             str
    extension:        str
    mime:             str
    kind:             FileKindName
    size:             int
    sha256:           str
    revision:         int
    version:          int
    flags:            List[str] = Field(default_factory=list)
    quarantined:      bool = False
    editable:         bool = False
    state:            FileState = 'active'
    source:           str
    origin:           Optional[str] = None
    pinned:           bool = False
    tag_ids:          List[int] = Field(default_factory=list)
    actor:            ActorName
    agent_id:         Optional[int] = None
    creator:          ActorName
    creator_agent_id: Optional[int] = None
    archived_at:      Optional[UTCDateTime] = None
    trashed_at:       Optional[UTCDateTime] = None
    created_at:       Optional[UTCDateTime] = None
    updated_at:       Optional[UTCDateTime] = None


class FilePage(ReadSchema):
    """
    One page of files and how many match in all.
    """

    items:  List[FileRead]
    total:  int
    offset: int
    limit:  int


class FileTextRead(ReadSchema):
    """
    A slice of a text file's content. `offset` and `length` count
    characters; `truncated` says more follows (continue at
    `offset + length`).
    """

    id:          int
    name:        str
    mime:        str
    version:     int
    revision:    int
    note_id:     Optional[int] = None
    text:        str
    offset:      int
    length:      int
    total_chars: int
    truncated:   bool


class FilePreview(ReadSchema):
    """
    A bounded preview: text for text kinds (`encoding: utf-8`), otherwise
    base64 bytes for a hex view (`encoding: base64`).
    """

    id:        int
    kind:      str
    mime:      str
    size:      int
    encoding:  Literal['utf-8', 'base64']
    text:      Optional[str] = None
    data:      Optional[str] = None
    offset:    int
    length:    int
    truncated: bool


class RedactedCopyRead(BaseModel):
    """
    A redacted copy: the new file, the original it came from (unchanged,
    with its checksum) and whether any credential was masked.
    """

    file:            FileRead
    original_id:     int
    original_sha256: str
    changed:         bool
