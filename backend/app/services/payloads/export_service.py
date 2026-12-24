"""
Payload export: one collection as TXT (chosen separator), JSON or CSV,
streamed page by page.
"""

import re

from dataclasses import dataclass
from typing import Any, AsyncIterator, Callable, Dict, List, Optional

from app.core.payloads import MEDIA_TYPES, ExportFormat, SeparatorName, renderer, resolve
from app.core.redaction.structures import as_record
from app.schemas.payloads import CollectionRead, ItemRead
from app.services.payloads.access import PayloadAccess
from app.services.payloads.item_service import item_read


EXPORT_PAGE = 2_000

ItemView = Callable[[List[ItemRead]], List[Dict[str, Any]]]


def plain_view(items: List[ItemRead]) -> List[Dict[str, Any]]:
    """
    Items as stored.
    """

    return [as_record(item) for item in items]


def file_name(name: str, format: ExportFormat) -> str:
    """
    A safe download file name for a collection.

    Args:
        name: Collection name.
        format: Export format.

    Returns:
        For example `xss-polyglots.txt`.
    """

    stem = re.sub(r'[^A-Za-z0-9._-]+', '-', name).strip('-.')[:80] or 'payloads'

    return f'{stem}.{format}'


@dataclass(frozen=True)
class Export:
    """
    A prepared export.

    Attributes:
        collection: The exported collection.
        format: Export format.
        media_type: Content type to serve.
        filename: Suggested file name.
        chunks: The export text, piece by piece.
    """

    collection: CollectionRead
    format:     ExportFormat
    media_type: str
    filename:   str
    chunks:     AsyncIterator[str]


class PayloadExportService(PayloadAccess):
    """
    Export collections.
    """

    async def export(
        self,
        collection_id: int,
        format:        ExportFormat = 'txt',
        separator:     SeparatorName = 'newline',
        delimiter:     Optional[str] = None,
        view:          ItemView = plain_view,
    ) -> Export:
        """
        Prepare an export. Lookup and validation happen here, so errors are
        raised before the first byte is sent.

        Args:
            collection_id: Collection primary key.
            format: `txt`, `json` or `csv`.
            separator: TXT separator preset, or `custom`.
            delimiter: Custom TXT separator with escape sequences.
            view: How item records are presented (as stored, or redacted
                for agents).

        Returns:
            The export with a lazy chunk iterator.
        """

        collection = await self.collection(collection_id)
        meta = self.serialize(collection)
        writer = renderer(format, resolve(separator, delimiter) if format == 'txt' else '\n')

        async def chunks() -> AsyncIterator[str]:
            """
            The export text, one page of items at a time.
            """

            yield writer.head(meta.model_dump(mode='json'))

            after = None
            first = True

            while True:
                rows = await self.items.page(meta.id, after, EXPORT_PAGE)

                if not rows:
                    break

                after = (rows[-1].position, rows[-1].id)

                yield writer.chunk(view([item_read(item) for item in rows]), first)

                first = False

            yield writer.tail()

        return Export(
            collection = meta,
            format     = format,
            media_type = MEDIA_TYPES[format],
            filename   = file_name(meta.name, format),
            chunks     = chunks(),
        )
