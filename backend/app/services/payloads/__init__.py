"""
Payload collections: the shared backend service behind the interface,
REST and MCP.

Collections are research objects of the Research Abstraction Layer, not an
Intruder detail: Intruder, Repeater and signatures read the same
collections, and any viewer can add a selection to one. Each use case runs
in a `PayloadScope` that decides which collections are reachable.
"""

from app.services.payloads.access import COLLECTION_EVENT, ITEMS_EVENT, PayloadScope, current_actor
from app.services.payloads.collection_service import PayloadCollectionService
from app.services.payloads.export_service import Export, PayloadExportService
from app.services.payloads.facade import PayloadServices
from app.services.payloads.import_service import PayloadImportService
from app.services.payloads.item_service import PayloadItemService, item_read
from app.services.payloads.normalize_service import PayloadNormalizeService
from app.services.payloads.seed import BuiltinPayloadSeeder, sync_builtin_payloads


__all__ = [
    'COLLECTION_EVENT',
    'ITEMS_EVENT',
    'BuiltinPayloadSeeder',
    'Export',
    'PayloadCollectionService',
    'PayloadExportService',
    'PayloadImportService',
    'PayloadItemService',
    'PayloadNormalizeService',
    'PayloadScope',
    'PayloadServices',
    'current_actor',
    'item_read',
    'sync_builtin_payloads',
]
