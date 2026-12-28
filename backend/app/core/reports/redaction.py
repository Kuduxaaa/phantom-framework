"""
Credentials masked in report records before an agent reads them.

A report repeats captured data (finding PoCs, request URLs) and text a
user may have pasted a token into. Every free-text field, at any depth,
goes through the text redactor under the MCP policy; ids, kinds, flags,
counts and times are kept.
"""

import re

from typing import Any, FrozenSet

from app.core.proxy.content import media_type
from app.core.redaction import redact_json, redact_text
from app.core.redaction.body import is_json
from app.core.redaction.structures import as_record
from app.core.reports.document import ReportDocument, document_from


TEXT_FIELDS: FrozenSet[str] = frozenset({
    'title', 'body', 'label', 'alias', 'message', 'content', 'markdown', 'description', 'poc', 'remediation',
    'affected_url', 'affected_parameter', 'url', 'target', 'note_title', 'note_body', 'client', 'program', 'tester',
    'footer', 'org_name', 'name', 'note', 'hint', 'request', 'response',
    'payload', 'excerpt', 'version',
})


JSON_OMITTED = '[JSON body omitted because the captured excerpt could not be safely redacted]'

BINARY_BODY = re.compile(r'\[[0-9,]+ bytes of [a-z0-9.+_-]+/[a-z0-9.+_-]+\]', re.I)


def redact_exchange(text: str) -> str:
    """
    Mask a report's captured HTTP message, including a frozen excerpt.
    Omit JSON bodies whose complete structure is unavailable.
    """

    head, separator, body = text.partition('\n\n')
    if not separator or not body or BINARY_BODY.fullmatch(body):
        return redact_text(text)

    declared = None
    for line in head.splitlines()[1:]:
        name, _, value = line.partition(':')
        if name.lower() == 'content-type':
            declared = media_type(value)
            break

    if not (is_json(body, declared) or is_json(body, None)):
        return redact_text(text)

    try:
        masked = redact_json(body, invalid=JSON_OMITTED)
    except (RecursionError, UnicodeError):
        masked = JSON_OMITTED

    return redact_text(head) + separator + masked


def redact_report_record(record: Any) -> Any:
    """
    A report, section, comment, snapshot or validation record with its
    text masked.

    Args:
        record: Schema, dict or list of either.

    Returns:
        A redacted copy as plain data; the input is not changed.
    """

    data = as_record(record)

    if isinstance(data, list):
        return [redact_report_record(item) for item in data]

    if not isinstance(data, dict):
        return data

    evidence = 'flow_id' in data
    result = {}
    for key, value in data.items():
        if isinstance(value, (list, dict)):
            value = redact_report_record(value)
        elif isinstance(value, str) and key in TEXT_FIELDS:
            value = redact_exchange(value) if evidence and key in ('request', 'response') else redact_text(value)
        result[key] = value

    return result


def redact_document(document: ReportDocument) -> ReportDocument:
    """
    A resolved report with every text masked, for exports under the
    `redact` export policy: bodies, notes, finding fields, evidence URLs,
    metadata, branding and reference labels.

    Args:
        document: The report as resolved.

    Returns:
        A redacted copy; the input is not changed.
    """

    data = redact_report_record(document.to_dict())
    data['labels'] = {key: redact_text(value) if isinstance(value, str) else value for key, value in document.labels.items()}

    return document_from(data)
