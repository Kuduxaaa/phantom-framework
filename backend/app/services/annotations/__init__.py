"""
Research annotations: tags, bookmarks, notes and saved views, the shared
backend service behind the interface, REST and MCP.

Annotations belong to the Research Object Model (`docs/architecture.md`):
one mechanism for every research object, so one tag can join a captured
request, a target and a finding into one line of inquiry. Everything is
workspace-scoped; `docs/guides/annotations.md` is the reference.
"""

from app.services.annotations.access import ANNOTATION_EVENT, TAG_EVENT, VIEW_EVENT, current_actor
from app.services.annotations.annotation_service import AnnotationService
from app.services.annotations.batch_service import AnnotationBatchService
from app.services.annotations.facade import AnnotationServices
from app.services.annotations.tag_service import TagService
from app.services.annotations.view_service import SavedViewService


__all__ = [
    'ANNOTATION_EVENT',
    'TAG_EVENT',
    'VIEW_EVENT',
    'AnnotationBatchService',
    'AnnotationService',
    'AnnotationServices',
    'SavedViewService',
    'TagService',
    'current_actor',
]
