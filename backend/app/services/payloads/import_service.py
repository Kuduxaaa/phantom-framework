"""
Payload import use cases: preview without saving, and import into a
collection (append or replace).

Both run the same pipeline, so a preview shows exactly what an import of
the same request would store: decode, parse, apply the explicit options,
and, with `dedupe`, skip values the collection already holds.
"""

import base64
import binascii

from dataclasses import dataclass, field
from typing import List, Optional, Set, Tuple

from app.core.agents import Action
from app.core.exceptions import InvalidValueError
from app.core.payloads import CsvOptions, TransformOptions, check_size, decode, fingerprint, overlong, parse, resolve, transform
from app.core.payloads.limits import MAX_ITEMS_PER_COLLECTION
from app.models import PayloadCollection, PayloadSource
from app.schemas.payloads import ImportPreview, ImportPreviewRequest, ImportRequest, ImportResult, ImportTarget
from app.services.payloads.access import PayloadAccess, current_actor
from app.services.payloads.writer import ItemWriter, Provenance


SCAN_PAGE = 5_000

SOURCES = {
    'file':      PayloadSource.IMPORT,
    'clipboard': PayloadSource.CLIPBOARD,
    'manual':    PayloadSource.MANUAL,
}


@dataclass
class Plan:
    """
    The values an import would store, with what the options changed.

    Attributes:
        values: Values to store, in order.
        encoding: Encoding the content was read with.
        size: Content size in bytes.
        parsed: Values before the options.
        empties: Empty values seen.
        duplicates: Values repeating an earlier value of the import.
        existing: Values the collection already holds.
        trimmed: Values trimming changed.
        dropped_empty: Empty values removed.
        dropped_duplicates: Duplicates removed (within the import and
            against the collection).
    """

    values:             List[str] = field(default_factory=list)
    encoding:           str = 'utf-8'
    size:               int = 0
    parsed:             int = 0
    empties:            int = 0
    duplicates:         int = 0
    existing:           int = 0
    trimmed:            int = 0
    dropped_empty:      int = 0
    dropped_duplicates: int = 0


def read_content(payload: ImportRequest) -> Tuple[str, str, int]:
    """
    Decode the request's content.

    Args:
        payload: Import request.

    Returns:
        (text, encoding label, size in bytes).

    Raises:
        InvalidValueError: The content is not base64, too large, or does
            not decode.
    """

    if payload.content_base64 is not None:
        try:
            data = base64.b64decode(payload.content_base64, validate=True)

        except (binascii.Error, ValueError):
            raise InvalidValueError('content_base64 is not valid base64', details={'field': 'content_base64'})

        check_size(data)
        text, encoding = decode(data, payload.encoding)

        return text, encoding, len(data)

    data = (payload.content or '').encode('utf-8', 'surrogatepass')
    check_size(data)

    return payload.content or '', 'utf-8', len(data)


def parse_request(payload: ImportRequest, text: str) -> List[str]:
    """
    Parse decoded content with the request's format and separator.
    """

    default = 'comma' if payload.format == 'csv' else 'newline'
    separator = resolve(payload.separator or default, payload.delimiter)
    options = CsvOptions(column=payload.csv_column, header=payload.csv_header)

    return parse(text, payload.format, separator, options)


class PayloadImportService(PayloadAccess):
    """
    Preview and run imports.
    """

    async def preview(self, payload: ImportPreviewRequest) -> ImportPreview:
        """
        Parse an import without saving anything.

        Args:
            payload: Content, format and options; with `collection_id`,
                values the collection holds are counted too.

        Returns:
            Counts, the first values and whether the result fits.
        """

        collection = await self.collection(payload.collection_id) if payload.collection_id else None
        plan = await self.plan(payload, collection)
        long_values = overlong(plan.values)
        held = (collection.item_count or 0) if collection is not None else 0

        return ImportPreview(
            format              = payload.format,
            encoding            = plan.encoding,
            bytes               = plan.size,
            parsed              = plan.parsed,
            count               = len(plan.values),
            empties             = plan.empties,
            duplicates          = plan.duplicates,
            existing_duplicates = plan.existing,
            trimmed             = plan.trimmed,
            too_long            = len(long_values),
            first_too_long      = long_values[0] if long_values else None,
            items               = plan.values[:payload.preview_items],
            truncated           = len(plan.values) > payload.preview_items,
            fits                = held + len(plan.values) <= MAX_ITEMS_PER_COLLECTION,
            item_limit          = MAX_ITEMS_PER_COLLECTION,
        )

    async def run(self, collection_id: int, payload: ImportTarget) -> ImportResult:
        """
        Import into a collection, appending or replacing its items, in one
        transaction.

        Args:
            collection_id: Collection primary key.
            payload: Content, format, options and mode.

        Returns:
            Counts and the collection afterwards.
        """

        collection = await self.writable(collection_id, Action.CREATE)
        replaced = 0

        if payload.mode == 'replace':
            replaced = collection.item_count or 0

            await self.items.clear(collection.id)
            await self.collections.set_totals(collection.id, 0, 0)
            await self.session.refresh(collection)

        plan = await self.plan(payload, collection)
        origin = Provenance(
            source = SOURCES[payload.origin],
            actor  = current_actor(),
            ref    = payload.filename if payload.origin == 'file' else None,
        )

        imported = await ItemWriter(self.collections, self.items).add(collection, plan.values, origin)

        await self.commit()

        result = await self.reload(collection)
        await self.items_changed('imported', result, imported, mode=payload.mode, replaced=replaced)

        return ImportResult(
            imported           = imported,
            skipped_empty      = plan.dropped_empty,
            skipped_duplicates = plan.dropped_duplicates,
            replaced           = replaced,
            encoding           = plan.encoding,
            collection         = result,
        )

    async def plan(self, payload: ImportRequest, collection: Optional[PayloadCollection]) -> Plan:
        """
        Run the import pipeline.

        Args:
            payload: Import request.
            collection: Target collection, if any.

        Returns:
            The plan.
        """

        text, encoding, size = read_content(payload)
        values = parse_request(payload, text)
        options = TransformOptions(trim=payload.trim, drop_empty=payload.drop_empty, dedupe=payload.dedupe)
        outcome = transform(values, options)
        plan = Plan(
            values             = outcome.values,
            encoding           = encoding,
            size               = size,
            parsed             = outcome.parsed,
            empties            = outcome.empties,
            duplicates         = outcome.duplicates,
            trimmed            = outcome.trimmed,
            dropped_empty      = outcome.dropped_empty,
            dropped_duplicates = outcome.dropped_duplicates,
        )

        if collection is None or not collection.item_count:
            return plan

        held = await self.fingerprints(collection)
        kept = []

        for value in plan.values:
            if fingerprint(value) not in held:
                kept.append(value)

                continue

            plan.existing += 1

            if not options.dedupe:
                kept.append(value)

        plan.dropped_duplicates += len(plan.values) - len(kept)
        plan.values = kept

        return plan

    async def fingerprints(self, collection: PayloadCollection) -> Set[bytes]:
        """
        Fingerprints of the values a collection holds, read page by page.

        Args:
            collection: Collection entity.

        Returns:
            16-byte digests.
        """

        digests: Set[bytes] = set()
        after = None

        while True:
            rows = await self.items.value_page(collection.id, after, SCAN_PAGE)

            if not rows:
                return digests

            after = (rows[-1][0], rows[-1][1])
            digests.update(fingerprint(value) for _position, _identifier, value in rows)
