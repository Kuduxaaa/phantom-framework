"""
One entry point to the annotation use cases of a unit of work.

Routers and MCP tools take this facade, so both interfaces build the same
services the same way.
"""

from sqlalchemy.ext.asyncio import AsyncSession

from app.core.events import EventBus
from app.services.annotations.annotation_service import AnnotationService
from app.services.annotations.batch_service import AnnotationBatchService
from app.services.annotations.tag_service import TagService
from app.services.annotations.view_service import SavedViewService


class AnnotationServices:
    """
    The annotation services bound to one session.

    Attributes:
        session: Database session of the unit of work.
        bus: Event bus for change announcements.
    """

    def __init__(self, session: AsyncSession, bus: EventBus):
        self.session = session
        self.bus = bus

    @property
    def tags(self) -> TagService:
        """
        Workspace tags.
        """

        return TagService(self.session, self.bus)

    @property
    def annotations(self) -> AnnotationService:
        """
        One object's annotation; batch reads.
        """

        return AnnotationService(self.session, self.bus)

    @property
    def batch(self) -> AnnotationBatchService:
        """
        Multi-select changes.
        """

        return AnnotationBatchService(self.session, self.bus)

    @property
    def views(self) -> SavedViewService:
        """
        Saved views.
        """

        return SavedViewService(self.session, self.bus)
