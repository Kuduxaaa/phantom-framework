"""
Workspace file endpoints (`docs/files/index.md`).

Fixed paths (`/files/stats`, `/files/starter-folders`, `/files/trash`,
`/files/upload`) are registered before `/files/{file_id}`.
"""

from typing import Tuple

from fastapi import APIRouter

from app.api.v1.files import attachments, content, files, lifecycle, revisions, storage


routers: Tuple[APIRouter, ...] = (
    storage.router,
    files.router,
    content.router,
    revisions.router,
    lifecycle.router,
    attachments.router,
)
