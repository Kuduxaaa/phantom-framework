"""
File content endpoints: text, previews, downloads, saving text,
replacing content and integrity checks.
"""

from typing import Annotated, Optional

from fastapi import APIRouter, Query, Request
from fastapi.responses import StreamingResponse

from app.api.deps import Files
from app.api.v1.files.download import file_response
from app.api.v1.files.files import declared_size
from app.core.files.limits import MAX_AGENT_READ_CHARS, MAX_MESSAGE_CHARS
from app.schemas.files import FilePreview, FileRead, FileTextRead, FileTextWrite, FileVerify


router = APIRouter(prefix='/files/{file_id}', tags=['files'])


@router.get('/text', response_model=FileTextRead)
async def read_text(
    file_id:  int,
    files:    Files,
    offset:   int = Query(default=0, ge=0),
    length:   int = Query(default=MAX_AGENT_READ_CHARS * 10, ge=1, le=MAX_AGENT_READ_CHARS * 100),
) -> FileTextRead:
    """
    The text of an editable file from `offset`, in characters, with its
    `version` for a later save. Binary and quarantined files are refused.
    """

    return await files.content.read_text(file_id, offset, length)


@router.put('/text', response_model=FileRead)
async def write_text(file_id: int, payload: FileTextWrite, files: Files) -> FileRead:
    """
    Save new text as a new revision. With `expected_version`, a save based
    on an older version is refused with 409 and the current version in
    the details.
    """

    return await files.content.write_text(file_id, payload)


@router.get('/preview', response_model=FilePreview)
async def preview_file(file_id: int, files: Files, offset: int = Query(default=0, ge=0)) -> FilePreview:
    """
    A bounded preview from a byte `offset`: up to 1 MiB of text, or up to
    64 KiB of base64 bytes for a hex view.
    """

    return await files.content.preview(file_id, offset)


@router.get('/content')
async def download_file(
    file_id:          int,
    files:            Files,
    inline:           bool = False,
    acknowledge_risk: bool = False,
) -> StreamingResponse:
    """
    The current content as an attachment, or `inline` for display (text
    as `text/plain`, images and PDF only). Quarantined files need
    `acknowledge_risk=true`.
    """

    return file_response(await files.content.download(file_id, None, inline, acknowledge_risk))


@router.put('/content', response_model=FileRead)
async def replace_content(
    file_id:          int,
    request:          Request,
    files:            Files,
    expected_version: Optional[int] = None,
    message:          Annotated[Optional[str], Query(max_length=MAX_MESSAGE_CHARS)] = None,
) -> FileRead:
    """
    Replace the content with the raw request body, as a new revision; the
    type is read again from the new bytes.
    """

    return await files.content.replace(file_id, request.stream(), declared_size(request), expected_version, message)


@router.get('/verify', response_model=FileVerify)
async def verify_file(file_id: int, files: Files) -> FileVerify:
    """
    Recompute the SHA-256 of the current content and compare it with the
    recorded one.
    """

    return await files.content.verify(file_id)
