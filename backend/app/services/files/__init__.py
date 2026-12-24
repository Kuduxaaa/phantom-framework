"""
Workspace file use cases (`docs/files/index.md`), shared by REST and MCP.

| Module | Concern |
|---|---|
| `access` | Repositories, ownership, attribution, representations, events |
| `placement` | Names, relative paths, the per-folder name rule, file count |
| `documents` | Markdown files that are research notes |
| `ingest` | Uploads and text created in place |
| `revision_service` | New revisions, retention, history and restore |
| `content_service` | Text reads, previews, downloads, integrity, saves, replacements |
| `reading` | Downloads and which files are read as text |
| `file_service` | List and search, metadata, rename, move, tags, archive |
| `copy_service` | Duplicates that share stored content |
| `lifecycle_service` | Trash, restore and purge |
| `storage_service` | Storage statistics, folders and starter folders |
| `views` | API representations |
| `records` | Revision rows and in-memory content |
| `facade` | The services of one unit of work |
"""

from app.services.files.access import DELETED_EVENT, EVENT
from app.services.files.reading import Download
from app.services.files.facade import FileServices


__all__ = ['DELETED_EVENT', 'Download', 'EVENT', 'FileServices']
