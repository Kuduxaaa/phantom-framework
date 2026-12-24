"""
Note schemas (`docs/guides/notes.md`).
"""

from datetime import datetime
from typing import List, Optional

from pydantic import Field

from app.core.notes.links import LinkKind
from app.core.notes.templates import NoteTemplate
from app.schemas.common import ReadSchema, Schema, UTCDateTime
from app.schemas.notes.fields import NoteBody, NoteTagIds, NoteTitle


class NoteCreate(Schema):
    """
    A new note. With `template`, an omitted title or body comes from the
    template; without one the title defaults to "Untitled".
    """

    title:     Optional[NoteTitle] = None
    body:      Optional[NoteBody] = None
    folder_id: Optional[int] = None
    pinned:    bool = False
    template:  Optional[NoteTemplate] = None
    tag_ids:   NoteTagIds = Field(default_factory=list)


class NoteUpdate(Schema):
    """
    Changes to a note; omitted fields are unchanged. `folder_id: null`
    moves the note to the top level, `template: null` clears the template
    and `tag_ids` replaces the tags (`null` or `[]` removes them).
    `base_updated_at` is the version the edit started from: when the note
    changed since (an agent, another window), a title or body change is
    refused with 409 `stale` instead of replacing that change.
    `resolve_conflict` saves over it on purpose as a new revision, so the
    replaced version stays in the history.
    """

    title:     Optional[NoteTitle] = None
    body:      Optional[NoteBody] = None
    folder_id: Optional[int] = None
    pinned:    Optional[bool] = None
    template:  Optional[NoteTemplate] = None
    tag_ids:   Optional[NoteTagIds] = None
    base_updated_at: Optional[datetime] = None
    resolve_conflict: bool = False


class NoteLinkRead(ReadSchema):
    """
    A resolved reference: the object's current label when it exists in the
    workspace; otherwise `exists` is false and `label` falls back to the
    alias written in the note, or `<kind> <id>`.
    """

    kind:   LinkKind
    id:     int
    label:  str
    exists: bool
    alias:  Optional[str] = None


class NoteRef(ReadSchema):
    """
    A note named in another note's backlinks.
    """

    id:          int
    title:       str
    archived_at: Optional[UTCDateTime] = None


class NoteSummary(ReadSchema):
    """
    A note without its body: what lists show. `excerpt` is the start of
    the body on one line; `tasks_total` / `tasks_done` count Markdown task
    items; `link_count` the distinct objects referenced.
    """

    id:          int
    folder_id:   Optional[int] = None
    title:       str
    excerpt:     str = ''
    pinned:      bool
    template:    Optional[NoteTemplate] = None
    actor:       str
    tag_ids:     List[int] = Field(default_factory=list)
    size:        int
    tasks_total: int
    tasks_done:  int
    link_count:  int = 0
    created_at:  Optional[UTCDateTime] = None
    updated_at:  Optional[UTCDateTime] = None
    archived_at: Optional[UTCDateTime] = None


class NotePage(ReadSchema):
    """
    One page of notes and the cursor of the next (None on the last).
    """

    items:       List[NoteSummary]
    next_cursor: Optional[str] = None


class NoteRead(NoteSummary):
    """
    A note with its body, resolved references in first-mention order,
    the notes that reference it, how many revisions it keeps and the
    Markdown file it backs in the workspace's file workspace.
    """

    body:           str
    file_id:        Optional[int] = None
    links:          List[NoteLinkRead] = Field(default_factory=list)
    backlinks:      List[NoteRef] = Field(default_factory=list)
    revision_count: int = 0


class Backlinks(ReadSchema):
    """
    The notes referencing one object, most recently changed first.
    """

    object: NoteLinkRead
    notes:  List[NoteSummary]


class GraphNode(ReadSchema):
    """
    A note or an object in the reference graph; `key` is `<kind>:<id>`.
    """

    key:    str
    kind:   LinkKind
    id:     int
    label:  str
    exists: bool


class GraphEdge(ReadSchema):
    """
    A reference from a note (`source`) to an object (`target`), by key.
    """

    source: str
    target: str


class NoteGraph(ReadSchema):
    """
    A workspace's notes, the objects they reference and the references.
    `truncated` is true when the edge bound was reached.
    """

    nodes:     List[GraphNode]
    edges:     List[GraphEdge]
    truncated: bool = False


class TemplateRead(ReadSchema):
    """
    A built-in template; `{date}` in title and body is filled in when a
    note is made from it.
    """

    name:        NoteTemplate
    title:       str
    description: str
    body:        str
