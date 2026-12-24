"""
Workspace file schemas (`docs/files/index.md`).
"""

from app.schemas.files.attachment import AttachmentCreate, AttachmentKind, AttachmentRead, AttachmentUpdate
from app.schemas.files.file import (
    FileCreate,
    FileDuplicate,
    FilePage,
    FilePreview,
    FileRead,
    FileTextRead,
    FileTextWrite,
    FileUpdate,
    RedactedCopyRead,
)
from app.schemas.files.storage import FileBrief, FileRevisionRead, FileVerify, StorageLimits, StorageStats


__all__ = [
    'AttachmentCreate',
    'AttachmentKind',
    'AttachmentRead',
    'AttachmentUpdate',
    'FileBrief',
    'FileCreate',
    'FileDuplicate',
    'FilePage',
    'FilePreview',
    'FileRead',
    'RedactedCopyRead',
    'FileRevisionRead',
    'FileTextRead',
    'FileTextWrite',
    'FileUpdate',
    'FileVerify',
    'StorageLimits',
    'StorageStats',
]
