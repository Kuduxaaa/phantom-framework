"""
Note folder endpoints.

Registered before `/notes/{note_id}`, so `/notes/folders` is not read as
an id.
"""

from typing import List

from fastapi import APIRouter, Response, status as http

from app.api.deps import Notes
from app.schemas.notes import FolderCreate, FolderRead, FolderUpdate


router = APIRouter(prefix='/notes/folders', tags=['notes'])


@router.get('', response_model=List[FolderRead])
async def list_folders(notes: Notes) -> List[FolderRead]:
    """
    Every folder of the workspace by name, with `parent_id` to build the tree
    and the active notes each holds directly.
    """

    return await notes.folders.list()


@router.post('', response_model=FolderRead, status_code=http.HTTP_201_CREATED)
async def create_folder(payload: FolderCreate, notes: Notes) -> FolderRead:
    """
    Create a folder; names are unique among siblings (409 otherwise).
    """

    return await notes.folders.create(payload)


@router.patch('/{folder_id}', response_model=FolderRead)
async def update_folder(folder_id: int, payload: FolderUpdate, notes: Notes) -> FolderRead:
    """
    Rename a folder or move it with everything inside it.
    """

    return await notes.folders.update(folder_id, payload)


@router.delete('/{folder_id}', status_code=http.HTTP_204_NO_CONTENT)
async def delete_folder(folder_id: int, notes: Notes) -> Response:
    """
    Delete a folder; its notes and subfolders move to its parent.
    """

    await notes.folders.delete(folder_id)

    return Response(status_code=http.HTTP_204_NO_CONTENT)
