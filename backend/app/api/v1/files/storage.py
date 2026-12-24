"""
File workspace endpoints of a whole workspace: storage statistics, starter
folders and emptying the trash. Registered before `/files/{file_id}`.
"""

from typing import Dict, List

from fastapi import APIRouter, status as http

from app.api.deps import Files
from app.schemas.files import StorageStats
from app.schemas.notes import FolderRead


router = APIRouter(prefix='/files', tags=['files'])


@router.get('/stats', response_model=StorageStats)
async def storage_stats(files: Files) -> StorageStats:
    """
    File count, sizes, revision storage, archived and trashed files, the
    largest files and the configured limits.
    """

    return await files.storage.stats()


@router.post('/starter-folders', response_model=List[FolderRead], status_code=http.HTTP_201_CREATED)
async def starter_folders(files: Files) -> List[FolderRead]:
    """
    Create the optional starter folders the workspace does not have yet
    (Research, Evidence, Payloads, Notes, Reports, Scripts, Documents,
    Attachments). Folders are shared with Notes.
    """

    return await files.storage.starter_folders()


@router.delete('/trash')
async def empty_trash(files: Files) -> Dict[str, int]:
    """
    Purge every file in the trash; returns how many.
    """

    return await files.lifecycle.empty_trash()
