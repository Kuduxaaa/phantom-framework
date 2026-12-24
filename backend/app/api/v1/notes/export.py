"""
Note export endpoints: Markdown downloads under the export redaction
policy.

Registered before `/notes/{note_id}`, so `/notes/export` is not read as
an id. `X-Phantom-Redacted` says whether credentials were masked and
`X-Phantom-Entries` how many notes the download holds.
"""

import os

from typing import Annotated, List, Optional
from urllib.parse import quote

from fastapi import APIRouter, Query, Response

from app.api.deps import Notes
from app.core.notes.limits import MAX_EXPORT_NOTES
from app.schemas.finding_transfer import ExportReview
from app.services.notes import NoteExport


router = APIRouter(prefix='/notes', tags=['notes'])


def download(export: NoteExport) -> Response:
    """
    The HTTP response of an export; the file name is sent in ASCII and
    in UTF-8 (RFC 6266).
    """

    stem, extension = os.path.splitext(export.filename)
    ascii_stem = stem.encode('ascii', 'ignore').decode('ascii').strip('-') or 'notes'
    ascii_name = f'{ascii_stem}{extension}'

    return Response(
        content    = export.data,
        media_type = export.media_type,
        headers    = {
            'Content-Disposition':    f'attachment; filename="{ascii_name}"; filename*=UTF-8\'\'{quote(export.filename)}',
            'X-Content-Type-Options': 'nosniff',
            'Cache-Control':          'no-store',
            'X-Phantom-Redacted':     'true' if export.redacted else 'false',
            'X-Phantom-Entries':      str(export.count),
        },
    )


@router.get('/export/review', response_model=ExportReview)
async def review_notes(
    notes:     Notes,
    folder_id: Optional[int] = None,
    ids:       Annotated[Optional[List[int]], Query(max_length=MAX_EXPORT_NOTES)] = None,
    archived:  bool = False,
) -> ExportReview:
    """
    The credentials an export of these notes (repeated `ids`, a folder,
    or the workspace) would carry; nothing is exported.
    """

    return await notes.exports.review(folder_id, ids or [], archived)


@router.get('/export')
async def export_notes(
    notes:     Notes,
    folder_id: Optional[int] = None,
    ids:       Annotated[Optional[List[int]], Query(max_length=MAX_EXPORT_NOTES)] = None,
    portable:  bool = True,
    archived:  bool = False,
    reveal:    Optional[bool] = None,
) -> Response:
    """
    Several notes as a ZIP of Markdown files laid out by folder: repeated
    `ids`, a folder with its subfolders, or the whole workspace. `portable`
    (default) turns references into plain text and leaves ids out;
    `archived=true` includes archived notes of a folder or workspace. The
    export policy applies: `ask` needs `reveal=true|false` (409 without),
    `redact` refuses `reveal=true` (403).
    """

    return download(await notes.exports.export_many(folder_id, ids or [], portable, archived, reveal))


@router.get('/{note_id}/export')
async def export_note(
    note_id:  int,
    notes:    Notes,
    portable: bool = True,
    reveal:   Optional[bool] = None,
) -> Response:
    """
    One note as a Markdown file with front matter, under the export
    policy as for several notes.
    """

    return download(await notes.exports.export_note(note_id, portable, reveal))
