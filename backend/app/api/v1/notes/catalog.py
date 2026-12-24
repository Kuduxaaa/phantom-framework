"""
Note endpoints across notes: built-in templates, the backlinks of an
object and the reference graph.

Registered before `/notes/{note_id}`, so these paths are not read as ids.
"""

from typing import List

from fastapi import APIRouter, Query

from app.api.deps import Notes
from app.core.notes.links import LinkKind
from app.schemas.notes import Backlinks, NoteGraph, TemplateRead


router = APIRouter(prefix='/notes', tags=['notes'])


@router.get('/templates', response_model=List[TemplateRead])
async def list_templates(notes: Notes) -> List[TemplateRead]:
    """
    The built-in research templates (journal, hypothesis, checklist,
    timeline, finding write-up).
    """

    await notes.notes.workspace()

    return notes.notes.templates()


@router.get('/backlinks', response_model=Backlinks)
async def backlinks(
    notes:    Notes,
    kind:     LinkKind,
    id:       int = Query(ge=0),
) -> Backlinks:
    """
    The notes that reference one object (`[[kind:id]]`), most recently
    changed first, up to 500; the object itself resolved, or
    `exists: false` when it is gone.
    """

    return await notes.links.backlinks(kind, id)


@router.get('/graph', response_model=NoteGraph)
async def graph(notes: Notes, archived: bool = False) -> NoteGraph:
    """
    Every note, the objects notes reference and the references between
    them (up to 5,000); `archived=true` includes archived notes.
    """

    return await notes.links.graph(archived)
