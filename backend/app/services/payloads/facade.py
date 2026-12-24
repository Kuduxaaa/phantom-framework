"""
One entry point to the payload use cases of a unit of work.

Routers and MCP tools take this facade instead of five services, so both
interfaces build the same collaborators the same way.
"""


from sqlalchemy.ext.asyncio import AsyncSession

from app.core.events import EventBus
from app.services.payloads.collection_service import PayloadCollectionService
from app.services.payloads.export_service import PayloadExportService
from app.services.payloads.import_service import PayloadImportService
from app.services.payloads.item_service import PayloadItemService
from app.services.payloads.normalize_service import PayloadNormalizeService


class PayloadServices:
    """
    The payload services bound to one session.

    Attributes:
        session: Database session of the unit of work.
        bus: Event bus for change announcements.
    """

    def __init__(self, session: AsyncSession, bus: EventBus):
        self.session = session
        self.bus = bus

    @property
    def collections(self) -> PayloadCollectionService:
        """
        Collection lifecycle.
        """

        return PayloadCollectionService(self.session, self.bus)

    @property
    def items(self) -> PayloadItemService:
        """
        Items: page, append, edit, delete.
        """

        return PayloadItemService(self.session, self.bus)

    @property
    def normalizer(self) -> PayloadNormalizeService:
        """
        Explicit transformations of stored items.
        """

        return PayloadNormalizeService(self.session, self.bus)

    @property
    def imports(self) -> PayloadImportService:
        """
        Import preview and import.
        """

        return PayloadImportService(self.session, self.bus)

    @property
    def exports(self) -> PayloadExportService:
        """
        Export.
        """

        return PayloadExportService(self.session, self.bus)
