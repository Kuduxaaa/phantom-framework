"""
Exporting attack results as CSV or JSON lines.

The export redaction policy applies as for body downloads, HAR and
frames: payloads, URLs and errors are masked by default (a payload taken
from a collection item lifted from captured traffic is masked whole),
`ask` needs `reveal=true|false` (409 without it), and a policy that
always redacts refuses `reveal=true` (403). Rows are read a page at a
time in the requested order; responses are not part of the export.
"""

import csv
import io
import json

from dataclasses import dataclass, replace
from typing import Any, AsyncIterator, Dict, List, Literal, Optional

from app.core.exceptions import ConflictError
from app.core.intruder.captured import captured_values, mask_captured
from app.core.intruder.limits import EXPORT_PAGE
from app.core.redaction import export_decision, placeholder, redact_text, redact_url
from app.core.redaction.policy import EXPORT_SETTING
from app.models import AttackResult
from app.repositories import ResultFilter
from app.services.intruder.result_service import AttackResultService
from app.services.setting_service import SettingService


ExportFormat = Literal['csv', 'jsonl']

COLUMNS = ('index', 'method', 'url', 'status_code', 'length', 'duration_ms', 'matched', 'error', 'sent', 'attempts')


@dataclass(frozen=True)
class ResultExport:
    """
    A prepared, streamable export.

    Attributes:
        filename: Suggested file name.
        media_type: Content type.
        redacted: Credentials are masked.
        chunks: Encoded text, a page of rows at a time.
    """

    filename:   str
    media_type: str
    redacted:   bool
    chunks:     AsyncIterator[str]


def payload_value(payload: Dict[str, Any], redact: bool) -> str:
    """
    A payload as exported.
    """

    value = payload.get('value') or ''

    if not redact or not value:
        return value

    return placeholder(value, 'captured') if payload.get('captured') else redact_text(value)


def export_record(row: AttackResult, redact: bool) -> Dict[str, Any]:
    """
    One result as an export record.
    """

    captured = captured_values(row.payloads or []) if redact else []

    return {
        'index':       row.idx,
        'payloads':    [{'position': item['position'], 'value': payload_value(item, redact)} for item in row.payloads or []],
        'method':      row.method,
        'url':         redact_url(mask_captured(row.url, captured)) if redact else row.url,
        'status_code': row.status_code or None,
        'length':      row.response_size or 0,
        'duration_ms': row.duration_ms if row.sent else None,
        'matched':     list(row.matched or []),
        'error':       redact_text(mask_captured(row.error, captured)) if redact and row.error else row.error,
        'sent':        bool(row.sent),
        'attempts':    row.attempts or 0,
    }


def csv_line(values: List[Any]) -> str:
    """
    One CSV line.
    """

    buffer = io.StringIO()
    csv.writer(buffer, lineterminator='\n').writerow(values)

    return buffer.getvalue()


class AttackResultExport(AttackResultService):
    """
    CSV and JSON lines exports of results.
    """

    async def export(
        self,
        vault_id:  int,
        attack_id: int,
        criteria:  ResultFilter,
        format:    ExportFormat,
        reveal:    Optional[bool],
    ) -> ResultExport:
        """
        Prepare an export. Every check happens here, before the first byte.

        Raises:
            NotFoundError: The attack is not in this vault.
            ConflictError: The policy asks and no choice was given.
            PermissionDeniedError: Reveal requested while the policy redacts.
        """

        attack = await self.owned(vault_id, attack_id)
        decision = export_decision((await SettingService(self.session, self.bus).redaction()).export.mode, reveal)

        if decision == 'ask':
            raise ConflictError(
                'Choose whether this export includes secrets',
                details = {'policy': EXPORT_SETTING, 'confirm': 'reveal=true or reveal=false'},
            )

        redact = decision == 'redact'
        positions = [position['name'] for position in attack.positions or []]
        baseline = await self.results.baseline(attack_id)
        length = baseline.response_size if baseline is not None else None
        first = replace(criteria, after=None, limit=EXPORT_PAGE, baseline_length=length)

        async def rows() -> AsyncIterator[AttackResult]:
            """
            Matching results, a page at a time.
            """

            page = first

            while True:
                found = await self.results.page(attack_id, page)

                for row in found:
                    yield row

                if len(found) < page.limit:
                    return

                page = replace(page, after=(self.results.sort_value(found[-1], page), found[-1].idx))

        async def chunks() -> AsyncIterator[str]:
            """
            The encoded export.
            """

            if format == 'csv':
                yield csv_line([COLUMNS[0], *[f'payload_{name}' for name in positions], *COLUMNS[1:]])

            async for row in rows():
                record = export_record(row, redact)

                if format == 'jsonl':
                    yield json.dumps(record, ensure_ascii=False, separators=(',', ':')) + '\n'

                    continue

                values = {item['position']: item['value'] for item in record['payloads']}
                matched = ' '.join(record['matched'])

                yield csv_line([
                    record['index'],
                    *[values.get(name, '') for name in positions],
                    record['method'], record['url'], record['status_code'] or '', record['length'],
                    '' if record['duration_ms'] is None else record['duration_ms'], matched,
                    record['error'] or '', str(record['sent']).lower(), record['attempts'],
                ])

        extension = 'csv' if format == 'csv' else 'jsonl'
        media_type = 'text/csv; charset=utf-8' if format == 'csv' else 'application/x-ndjson; charset=utf-8'

        return ResultExport(f'phantom-attack-{attack_id}-results.{extension}', media_type, redact, chunks())
