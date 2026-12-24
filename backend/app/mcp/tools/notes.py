"""
Research note tools: list and search, read, create and change notes;
append to a journal without rewriting it.

Notes an agent writes record `actor: agent`. Titles, bodies, excerpts and
reference labels reach agents through the MCP redaction policy; text that
still carries a redaction placeholder is refused on write. Revisions,
archive, delete, export and folder changes are left to the user's
interface.
"""

from typing import Annotated, Any, Dict, List, Optional

from pydantic import Field

from app.core.agents.permissions import Action, Resource
from app.core.annotations.limits import MAX_QUERY_TAGS
from app.core.notes.limits import DEFAULT_PAGE, MAX_PAGE, MAX_SEARCH_CHARS
from app.core.notes.templates import NoteTemplate
from app.mcp.disclosure import RevealSecrets
from app.mcp.toolkit import Toolkit
from app.mcp.tools.note_params import AppendText, FolderId, MarkdownText, NoteId, NoteTagIds, TitleText, refuse_masked_text
from app.mcp.tools.payload_params import optional
from app.repositories import NoteFilter
from app.schemas.notes import NoteCreate, NoteUpdate
from app.services.notes.views import decode_cursor


Template = Annotated[Optional[NoteTemplate], Field(description=(
    'Built-in template: journal, hypothesis, checklist, timeline or finding (write-up); see note_templates.'
))]


SearchText = Annotated[str, Field(max_length=MAX_SEARCH_CHARS, description='Words that must each appear in the title or body (case-insensitive).')]

CursorText = Annotated[str, Field(max_length=200, description='next_cursor of the previous page.')]


def register(toolkit: Toolkit) -> None:
    """
    Register the note tools.

    Args:
        toolkit: Tool registry bound to the runtime.
    """

    @toolkit.tool('note_list', requires=(Resource.NOTES, Action.READ), read_only=True)
    async def note_list(
        search:    Optional[SearchText] = None,
        folder_id: Annotated[Optional[FolderId], Field(description='Only notes of this folder.')] = None,
        recursive: Annotated[bool, Field(description='With folder_id, include its subfolders.')] = False,
        tag_ids:   Annotated[Optional[List[int]], Field(max_length=MAX_QUERY_TAGS, description='Notes carrying any of these tags.')] = None,
        pinned:    Annotated[Optional[bool], Field(description='Only pinned (true) or unpinned (false) notes.')] = None,
        template:  Template = None,
        archived:  Annotated[bool, Field(description='Archived notes instead of active ones.')] = False,
        cursor:    Optional[CursorText] = None,
        limit:     Annotated[int, Field(ge=1, le=MAX_PAGE, description='Page size.')] = DEFAULT_PAGE,
    ) -> Dict[str, Any]:
        """
        List or search the workspace's notes without their bodies; with search, notes whose title holds more of the words come first.

        Returns:
            {items: [{id, title, excerpt, folder_id, tag_ids, pinned,
            template, actor, size, tasks_total, tasks_done, link_count,
            updated_at, ...}], next_cursor, redacted}.
        """

        disclosure = await toolkit.disclosure()

        criteria = NoteFilter(
            tag_ids  = tag_ids or [],
            pinned   = pinned,
            template = template.value if template else None,
            archived = archived,
            cursor   = decode_cursor(cursor),
            limit    = limit,
        )

        async with toolkit.services() as services:
            page = await services.notes.notes.list(criteria, folder_id, recursive, search)

        return {**disclosure.notes(page), **disclosure.marker}

    @toolkit.tool('note_get', requires=(Resource.NOTES, Action.READ), read_only=True)
    async def note_get(note_id: NoteId, reveal_secrets: RevealSecrets = None) -> Dict[str, Any]:
        """
        One note with its Markdown body, its references resolved ({kind, id, label, exists}) and the notes that reference it.

        Returns:
            The note with `body`, `links`, `backlinks`, `revision_count`
            and `redacted`.
        """

        disclosure = await toolkit.disclosure(reveal_secrets)

        async with toolkit.services() as services:
            note = await services.notes.notes.get(note_id)

        return {**disclosure.notes(note), **disclosure.marker}

    @toolkit.tool('note_create', requires=(Resource.NOTES, Action.CREATE))
    async def note_create(
        title:     Optional[TitleText] = None,
        body:      Optional[MarkdownText] = None,
        template:  Template = None,
        folder_id: Annotated[Optional[FolderId], Field(description='Folder to file the note in; omit for the top level.')] = None,
        tag_ids:   Optional[NoteTagIds] = None,
        pinned:    Annotated[bool, Field(description='Pin the note.')] = False,
    ) -> Dict[str, Any]:
        """
        Create a note, empty or from a built-in template (an omitted title or body comes from the template). Recorded with actor "agent".

        Returns:
            The note as note_get returns it.
        """

        refuse_masked_text(title=title, body=body)

        disclosure = await toolkit.disclosure()
        payload = NoteCreate.model_validate(optional(title=title, body=body, template=template, folder_id=folder_id, tag_ids=tag_ids, pinned=pinned))

        async with toolkit.services() as services:
            note = await services.notes.notes.create(payload)

        return {**disclosure.notes(note), **disclosure.marker}

    @toolkit.tool('note_update', requires=(Resource.NOTES, Action.UPDATE))
    async def note_update(
        note_id:   NoteId,
        title:     Optional[TitleText] = None,
        body:      Optional[MarkdownText] = None,
        append:    Optional[AppendText] = None,
        folder_id: Annotated[Optional[int], Field(description='Move to this folder; 0 moves to the top level; omit to keep.')] = None,
        tag_ids:   Annotated[Optional[NoteTagIds], Field(description='Replaces the tags as a whole ([] removes them); omit to keep.')] = None,
        pinned:    Annotated[Optional[bool], Field(description='Pin (true) or unpin (false); omit to keep.')] = None,
    ) -> Dict[str, Any]:
        """
        Change a note; omitted arguments keep their value. Use append to add to a note without rewriting text you read redacted. Recorded with actor "agent".

        Returns:
            The note as note_get returns it.
        """

        refuse_masked_text(title=title, body=body, append=append)

        disclosure = await toolkit.disclosure()
        values = optional(title=title, body=body, tag_ids=tag_ids, pinned=pinned)

        if folder_id is not None:
            values['folder_id'] = folder_id or None

        payload = NoteUpdate.model_validate(values)

        async with toolkit.services() as services:
            note = await services.notes.notes.update(note_id, payload, append)

        return {**disclosure.notes(note), **disclosure.marker}
