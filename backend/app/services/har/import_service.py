"""
HAR import into a vault's history.
"""

import uuid

from dataclasses import dataclass
from typing import Any, Dict, List

from sqlalchemy.ext.asyncio import AsyncSession

from app.core.events import EventBus
from app.core.har import EntryError, ImportedEntry, load_document, parse_entry
from app.core.har.limits import IMPORT_BATCH
from app.core.redaction import in_agent_call
from app.core.scope_patterns import join_port
from app.models import FlowSource
from app.repositories import ProxyFlowRepository, WsFrameRepository, WsSessionRepository
from app.schemas.har import HarImportResult
from app.services.base import BaseService
from app.services.capture import CaptureService
from app.services.har.import_report import ImportReport
from app.services.har.import_websocket import frame_rows, session_values
from app.services.vault_service import VaultService


IMPORT_EVENT = 'proxy.imported'


@dataclass(frozen=True)
class HarImportOptions:
    """
    How a HAR file is imported.

    Attributes:
        dry_run: Check and count only; store nothing.
        in_scope_only: Import only entries in the vault's scope.
        preview: Entry summaries to return.
    """

    dry_run:       bool = False
    in_scope_only: bool = False
    preview:       int = 20


def flow_row(entry: ImportedEntry, vault_id: int, in_scope: bool, batch: str) -> Dict[str, Any]:
    """
    Column values of an imported flow.

    The flow is recorded when it ended, like a captured one, so
    `created_at` is the entry's start plus its time.
    """

    return {
        'vault_id':           vault_id,
        'source':             FlowSource.IMPORT,
        'method':             entry.method,
        'scheme':             entry.target.scheme,
        'host':               entry.target.host,
        'port':               entry.target.port,
        'path':               entry.target.path,
        'query':              entry.target.query,
        'http_version':       entry.http_version,
        'request_headers':    entry.request_headers,
        'request_body':       entry.request.data or None,
        'request_size':       entry.request.size,
        'request_truncated':  entry.request.truncated,
        'status_code':        entry.status_code,
        'response_headers':   entry.response_headers,
        'response_body':      entry.response.data or None,
        'response_size':      entry.response.size,
        'response_truncated': entry.response.truncated,
        'mime_type':          entry.mime_type,
        'duration_ms':        entry.duration_ms,
        'in_scope':           in_scope,
        'error':              entry.error,
        'intercepted':        entry.intercepted,
        'edited':             entry.edited,
        'import_batch':       batch,
        'created_at':         entry.finished_at,
        'kind':               entry.kind,
    }


class HarImportService(BaseService):
    """
    Check a HAR file and store its valid entries as flows.

    The whole import is one transaction: either every importable entry
    is stored or none is. One `proxy.imported` event announces it,
    instead of one `proxy.flow` per entry.
    """

    def __init__(self, session: AsyncSession, bus: EventBus):
        super().__init__(session, bus)

        self.vaults = VaultService(session, bus)
        self.flows = ProxyFlowRepository(session)
        self.sessions = WsSessionRepository(session)
        self.frames = WsFrameRepository(session)

    async def run(self, vault_id: int, data: bytes, options: HarImportOptions) -> HarImportResult:
        """
        Import (or, with `dry_run`, preview) a HAR file.

        Entries are validated one by one; invalid ones are skipped with a
        reason. Valid entries are stored in the order they ended (the
        order Phantom records flows in), with `source = import`, their
        original time stamps, `in_scope` from the vault's scope now, and
        the id of this import (`batch`).

        Args:
            vault_id: Vault receiving the flows.
            data: HAR file bytes.
            options: Dry run, scope filter and preview size.

        Returns:
            Counts, hosts, skipped entries and the first summaries.

        Raises:
            NotFoundError: If the vault does not exist.
            InvalidValueError: The file is too large, not JSON, not HAR,
                or has too many entries.
        """

        vault = await self.vaults.get(vault_id)
        document = load_document(data)
        report = ImportReport(options.preview, options.in_scope_only)
        accepted: List[tuple] = []
        capture = CaptureService(self.session, self.bus)
        body_limit = await capture.body_limit()
        ws_limits = await capture.ws_import_limits()

        for index, raw in enumerate(document.entries):
            document.entries[index] = None

            try:
                entry = parse_entry(raw, body_limit, ws_limits)

            except EntryError as error:
                report.skip(index, str(error))

                continue

            in_scope = vault.scope.covers_host(join_port(entry.target.host, entry.target.port))

            if report.accept(index, entry, in_scope) and not options.dry_run:
                accepted.append((entry, in_scope))

        if options.dry_run or not accepted:
            return report.result(document, options.dry_run, None)

        batch = uuid.uuid4().hex

        await self.store(vault_id, accepted, batch)
        await self.commit()

        await self.announce(IMPORT_EVENT, {
            'count': len(accepted),
            'batch': batch,
            'actor': 'agent' if in_agent_call() else 'user',
        }, vault_id=vault_id)

        return report.result(document, False, batch)

    async def store(self, vault_id: int, accepted: List[tuple], batch: str) -> None:
        """
        Insert the accepted entries in the order they ended, in batches;
        entries that ended together keep their order in the file.

        Args:
            vault_id: Owning vault.
            accepted: (entry, in_scope) pairs.
            batch: Import id.
        """

        accepted.sort(key=lambda item: item[0].finished_at)

        for start in range(0, len(accepted), IMPORT_BATCH):
            chunk = accepted[start:start + IMPORT_BATCH]

            if all(entry.websocket is None for entry, _in_scope in chunk):
                await self.flows.insert_many([flow_row(entry, vault_id, in_scope, batch) for entry, in_scope in chunk])

                continue

            for entry, in_scope in chunk:
                flow_id = await self.flows.insert_one(flow_row(entry, vault_id, in_scope, batch))

                if entry.websocket is not None:
                    await self.store_session(flow_id, entry)

    async def store_session(self, flow_id: int, entry: ImportedEntry) -> None:
        """
        Store the summary and messages of an imported WebSocket session.

        Args:
            flow_id: Its stored handshake flow.
            entry: The imported entry.
        """

        await self.sessions.insert(session_values(flow_id, entry))

        rows = frame_rows(flow_id, entry.websocket or [])

        for start in range(0, len(rows), IMPORT_BATCH):
            await self.frames.insert_many(rows[start:start + IMPORT_BATCH])
