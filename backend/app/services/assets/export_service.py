"""
Inventory exports as JSON, CSV or CycloneDX (`app.services.assets.cyclonedx`)
under the export redaction policy.

The export holds the assets a filter selects (at most 50,000), with
their summary fields, sources and custom fields. `redact` masks
credentials in values, keys, attributes and custom fields; `reveal`
keeps them; `ask` needs an explicit choice per export. CSV cells that a
spreadsheet would read as a formula are prefixed with `'`.
"""

import csv
import io
import json

from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from app.config import settings
from app.core.assets.limits import MAX_EXPORT_ASSETS
from app.core.exceptions import ConflictError, InvalidValueError
from app.core.redaction import redact_data, redact_text
from app.core.redaction.policy import EXPORT_SETTING, export_decision
from app.repositories import AssetFilter
from app.services.assets.cyclonedx import bom
from app.services.assets.access import AssetAccess, encode_cursor, decode_cursor
from app.services.assets.views import summary
from app.services.setting_service import SettingService


COLUMNS = ('id', 'type', 'value', 'key', 'host', 'review', 'scope', 'active', 'confidence', 'observation_count', 'first_seen_at', 'last_seen_at', 'origin', 'sources', 'custom_fields')

PAGE = 1_000


@dataclass(frozen=True)
class AssetExport:
    """
    A finished export.
    """

    filename:   str
    media_type: str
    data:       bytes
    count:      int
    redacted:   bool


def cell(value: Any) -> str:
    """
    A CSV cell that no spreadsheet runs as a formula.
    """

    text = value if isinstance(value, str) else json.dumps(value, ensure_ascii=False) if isinstance(value, (dict, list)) else str(value)

    return f"'{text}" if text[:1] in ('=', '+', '-', '@', '\t', '\r') else text


def masked(record: Dict[str, Any]) -> Dict[str, Any]:
    """
    A record with credentials masked in every text it carries.
    """

    record = dict(record)

    for name in ('value', 'key'):
        record[name] = redact_text(record[name])

    record['attributes'] = redact_data(record.get('attributes') or {})
    record['custom_fields'] = {key: redact_text(value) for key, value in (record.get('custom_fields') or {}).items()}

    return record


class AssetExportService(AssetAccess):
    """
    Downloads of the inventory.
    """

    async def redacts(self, reveal: Optional[bool]) -> bool:
        """
        Whether this export masks credentials, from the export policy.

        Raises:
            ConflictError: The policy asks and no choice was given.
            PermissionDeniedError: `reveal=true` while the policy redacts.
        """

        policy = await SettingService(self.session, self.bus).redaction()
        decision = export_decision(policy.export.mode, reveal)

        if decision == 'ask':
            raise ConflictError('Choose whether this export includes secrets', details={'policy': EXPORT_SETTING, 'confirm': 'reveal=true or reveal=false'})

        return decision == 'redact'

    async def records(self, criteria: AssetFilter) -> List[Dict[str, Any]]:
        """
        Summary records of the selected assets, oldest id first.

        Raises:
            InvalidValueError: More than 50,000 assets are selected.
        """

        if await self.assets.total(criteria) > MAX_EXPORT_ASSETS:
            raise InvalidValueError(f'At most {MAX_EXPORT_ASSETS} assets per export; narrow the filter', details={'limit': MAX_EXPORT_ASSETS})

        found: List[Dict[str, Any]] = []
        cursor: Optional[str] = None

        while True:
            rows = await self.assets.page(criteria, 'value', decode_cursor(cursor, str), PAGE)
            found += [summary(row).model_dump(mode='json', exclude={'bookmarked', 'tag_ids', 'has_note', 'finding_count'}) for row in rows]

            if len(rows) < PAGE:
                return found

            cursor = encode_cursor(rows[-1].value, rows[-1].id)

    async def export(self, criteria: AssetFilter, format: str, reveal: Optional[bool]) -> AssetExport:
        """
        The selected assets as a JSON, CSV or CycloneDX file.
        """

        await self.workspace()

        redact = await self.redacts(reveal)
        records = [masked(record) if redact else record for record in await self.records(criteria)]
        stamp = f'{datetime.now(timezone.utc):%Y%m%d-%H%M%S}'

        if format == 'csv':
            buffer = io.StringIO()
            writer = csv.writer(buffer, lineterminator='\n')
            writer.writerow(COLUMNS)

            for record in records:
                record['sources'] = sorted(record.get('sources') or {})
                writer.writerow([cell(record.get(column, '')) for column in COLUMNS])

            return AssetExport(f'assets-{stamp}.csv', 'text/csv; charset=utf-8', buffer.getvalue().encode('utf-8'), len(records), redact)

        if format == 'cyclonedx':
            document = bom(records, redact, settings.VERSION)
            data = json.dumps(document, ensure_ascii=False, indent=2).encode('utf-8')

            return AssetExport(f'assets-{stamp}.cdx.json', 'application/vnd.cyclonedx+json', data, len(document['components']) + len(document['services']), redact)

        document = {'exported_at': datetime.now(timezone.utc).isoformat(), 'redacted': redact, 'count': len(records), 'assets': records}
        data = json.dumps(document, ensure_ascii=False, indent=2).encode('utf-8')

        return AssetExport(f'assets-{stamp}.json', 'application/json', data, len(records), redact)
