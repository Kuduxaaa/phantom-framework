"""
Note revision endpoints.
"""

from typing import List

from fastapi import APIRouter

from app.api.deps import Notes
from app.schemas.notes import NoteRead, RevisionRead, RevisionSummary


router = APIRouter(prefix='/notes/{note_id}/revisions', tags=['notes'])


@router.get('', response_model=List[RevisionSummary])
async def list_revisions(note_id: int, notes: Notes) -> List[RevisionSummary]:
    """
    A note's revisions, newest first, without bodies (up to 200 kept).
    """

    return await notes.revisions.history(note_id)


@router.get('/{revision_id}', response_model=RevisionRead)
async def get_revision(note_id: int, revision_id: int, notes: Notes) -> RevisionRead:
    """
    One revision with its title and body.
    """

    return await notes.revisions.read_revision(note_id, revision_id)


@router.post('/{revision_id}/restore', response_model=NoteRead)
async def restore_revision(note_id: int, revision_id: int, notes: Notes) -> NoteRead:
    """
    Make a revision the note's content again, recorded as a new revision.
    """

    return await notes.revisions.restore(note_id, revision_id)
