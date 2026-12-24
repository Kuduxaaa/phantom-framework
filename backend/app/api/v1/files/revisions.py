"""
File revision endpoints: history, one revision, its content and restore.
"""

from typing import List, Optional

from fastapi import APIRouter
from fastapi.responses import StreamingResponse

from app.api.deps import Files
from app.api.v1.files.download import file_response
from app.schemas.files import FileRead, FileRevisionRead


router = APIRouter(prefix='/files/{file_id}/revisions', tags=['files'])


@router.get('', response_model=List[FileRevisionRead])
async def list_revisions(file_id: int, files: Files) -> List[FileRevisionRead]:
    """
    A file's revisions, newest first (a note-backed file: its note's).
    """

    return await files.content.history(file_id)


@router.get('/{number}', response_model=FileRevisionRead)
async def get_revision(file_id: int, number: int, files: Files) -> FileRevisionRead:
    """
    One revision with its checksum.
    """

    return await files.content.revision(file_id, number)


@router.get('/{number}/content')
async def download_revision(file_id: int, number: int, files: Files, acknowledge_risk: bool = False) -> StreamingResponse:
    """
    One stored revision's content as an attachment.
    """

    return file_response(await files.content.download(file_id, number, False, acknowledge_risk))


@router.post('/{number}/restore', response_model=FileRead)
async def restore_revision(file_id: int, number: int, files: Files, expected_version: Optional[int] = None) -> FileRead:
    """
    Make a revision's content current again, recorded as a new revision.
    """

    return await files.content.restore(file_id, number, expected_version)
