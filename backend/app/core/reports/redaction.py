"""
Credentials masked in report records before an agent reads them.

A report repeats captured data (finding PoCs, request URLs) and text a
user may have pasted a token into. Every free-text field, at any depth,
goes through the text redactor under the MCP policy; ids, kinds, flags,
counts and times are kept.
"""

from typing import Any, FrozenSet

from app.core.redaction import redact_text
from app.core.redaction.structures import as_record
from app.core.reports.document import ReportDocument, document_from


TEXT_FIELDS: FrozenSet[str] = frozenset({
    'title', 'body', 'label', 'alias', 'message', 'content', 'markdown', 'description', 'poc', 'remediation',
    'affected_url', 'affected_parameter', 'url', 'target', 'note_title', 'note_body', 'client', 'program', 'tester',
    'footer', 'org_name', 'name', 'note', 'hint', 'request', 'response',
    'payload', 'excerpt',
})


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

    return {
        key: redact_text(value) if key in TEXT_FIELDS and isinstance(value, str) else redact_report_record(value) if isinstance(value, (list, dict)) else value
        for key, value in data.items()
    }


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
