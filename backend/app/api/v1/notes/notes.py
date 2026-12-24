"""
Note endpoints: list and search, create, read, change, archive, restore
and delete.
"""

from typing import Annotated, List, Literal, Optional

from fastapi import APIRouter, Query, Response, status as http

from app.api.deps import Notes
from app.core.annotations.limits import MAX_QUERY_TAGS
from app.core.notes.limits import DEFAULT_PAGE, MAX_PAGE, MAX_SEARCH_CHARS
from app.core.notes.templates import NoteTemplate
from app.repositories import NoteFilter
from app.schemas.notes import NoteCreate, NotePage, NoteRead, NoteUpdate
from app.services.notes.views import decode_cursor


router = APIRouter(prefix='/notes', tags=['notes'])


@router.get('', response_model=NotePage)
async def list_notes(
    notes:      Notes,
    folder_id:  Optional[int] = None,
    recursive:  bool = False,
    unfiled:    bool = False,
    tag:        Annotated[Optional[List[int]], Query(max_length=MAX_QUERY_TAGS)] = None,
    pinned:     Optional[bool] = None,
    template:   Optional[NoteTemplate] = None,
    open_tasks: bool = False,
    actor:      Optional[Literal['user', 'agent']] = None,
    search:     Annotated[Optional[str], Query(max_length=MAX_SEARCH_CHARS)] = None,
    archived:   bool = False,
    cursor:     Optional[str] = None,
    limit:      int = Query(default=DEFAULT_PAGE, ge=1, le=MAX_PAGE),
) -> NotePage:
    """
    A page of notes without bodies, newest change first; with `search`,
    notes whose title holds more of the words come first. `folder_id`
    (with `recursive` for subfolders) or `unfiled` (top level only),
    repeated `tag` (any of), `pinned`, `template`, `open_tasks` (unticked
    task items), `actor` (who last wrote it) and `archived` (archived
    notes instead of active ones) all must hold. Continue with
    `cursor=next_cursor`.
    """

    criteria = NoteFilter(
        unfiled    = unfiled,
        tag_ids    = tag or [],
        pinned     = pinned,
        template   = template.value if template else None,
        open_tasks = open_tasks,
        actor      = actor,
        archived   = archived,
        cursor     = decode_cursor(cursor),
        limit      = limit,
    )

    return await notes.notes.list(criteria, folder_id, recursive, search)


@router.post('', response_model=NoteRead, status_code=http.HTTP_201_CREATED)
async def create_note(payload: NoteCreate, notes: Notes) -> NoteRead:
    """
    Create a note, empty or from a built-in `template`. Announces
    `note.updated` (created).
    """

    return await notes.notes.create(payload)


@router.get('/{note_id}', response_model=NoteRead)
async def get_note(note_id: int, notes: Notes) -> NoteRead:
    """
    One note with its body, resolved references (`exists: false` for an
    object that is gone) and the notes that reference it.
    """

    return await notes.notes.get(note_id)


@router.patch('/{note_id}', response_model=NoteRead)
async def update_note(note_id: int, payload: NoteUpdate, notes: Notes) -> NoteRead:
    """
    Change title, body, folder, pin, template or tags. Saves of the same
    writer within a minute share one revision (autosave).
    """

    return await notes.notes.update(note_id, payload)


@router.post('/{note_id}/archive', response_model=NoteRead)
async def archive_note(note_id: int, notes: Notes) -> NoteRead:
    """
    Archive a note: left out of default lists, kept with its revisions.
    """

    return await notes.notes.archive(note_id, True)


@router.post('/{note_id}/restore', response_model=NoteRead)
async def restore_note(note_id: int, notes: Notes) -> NoteRead:
    """
    Bring an archived note back.
    """

    return await notes.notes.archive(note_id, False)


@router.delete('/{note_id}', status_code=http.HTTP_204_NO_CONTENT)
async def delete_note(note_id: int, notes: Notes) -> Response:
    """
    Delete a note with its revisions. Announces `note.deleted`.
    """

    await notes.notes.delete(note_id)

    return Response(status_code=http.HTTP_204_NO_CONTENT)
