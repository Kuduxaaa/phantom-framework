"""
Redact the records the workstation hands out.

Each function takes a record as a schema or as its JSON form (a dict, as
`model_dump(mode='json')` produces it) and returns a new JSON-compatible
dict. Inputs are never modified, and nothing here reads or writes stored
data: redaction is a view.

Known text fields (URLs, headers, bodies, logs) are redacted by kind.
Free-form data (finding evidence, scan configuration and progress) goes
through `app.core.redaction.walker.redact_data`.
"""

import base64
import binascii

from typing import Any, Dict, List, Optional

from pydantic import BaseModel

from app.core.proxy.content import content_codings
from app.core.redaction.body import redact_body, redact_bytes
from app.core.redaction.text import redact_headers, redact_query, redact_text
from app.core.redaction.walker import redact_data


Record = Dict[str, Any]


def as_record(value: Any) -> Any:
    """
    The JSON form of a schema, or a deep copy of plain data.

    Args:
        value: Schema instance, dict, list or scalar.

    Returns:
        JSON-compatible data the caller may change freely.
    """

    if isinstance(value, BaseModel):
        return value.model_dump(mode='json')

    if isinstance(value, dict):
        return {key: as_record(item) for key, item in value.items()}

    if isinstance(value, (list, tuple)):
        return [as_record(item) for item in value]

    return value


def redact_optional(value: Optional[str]) -> Optional[str]:
    """
    Redact a text field that may be missing.
    """

    return None if value is None else redact_text(value)


def redact_encoded(content: str, encoding: str, mime: Optional[str]) -> str:
    """
    Redact body content given as UTF-8 text or base64.

    Args:
        content: Body content.
        encoding: 'utf-8' or 'base64'.
        mime: Media type, if known.

    Returns:
        Redacted content in the same encoding.
    """

    if encoding != 'base64':
        return redact_body(content, mime)

    try:
        data = base64.b64decode(content, validate=True)

    except (binascii.Error, ValueError):
        return redact_text(content)

    return base64.b64encode(redact_bytes(data, mime)).decode('ascii')


def redact_message_body(body: Any, mime: Optional[str] = None) -> Optional[Record]:
    """
    Redact a body record ({encoding, content, mime?, ...}).

    Args:
        body: MessageBody or RawBody, as schema or dict, or None.
        mime: Media type to use when the record carries none.

    Returns:
        The redacted record, or None.
    """

    record = as_record(body)

    if not record:
        return record

    if not record.get('decoded') and content_codings(record.get('content_encoding')):
        return {**record, 'content': '', 'omitted': 'undecodable_body'}

    record['content'] = redact_encoded(record.get('content') or '', record.get('encoding', 'utf-8'), record.get('mime') or mime)

    return record


def redact_flow(flow: Any) -> Record:
    """
    Redact a flow summary or flow detail.

    Args:
        flow: FlowSummary or FlowDetail.

    Returns:
        The redacted flow record.
    """

    record = as_record(flow)

    for field in ('path', 'url', 'error', 'note'):
        if record.get(field):
            record[field] = redact_text(record[field])

    if record.get('query'):
        record['query'] = redact_query(record['query'])

    for field in ('request_headers', 'response_headers'):
        if record.get(field):
            record[field] = [list(pair) for pair in redact_headers(record[field])]

    for field in ('request_body', 'response_body'):
        if record.get(field):
            record[field] = redact_message_body(record[field])

    if record.get('websocket'):
        record['websocket']['close_reason'] = redact_optional(record['websocket'].get('close_reason'))

    return record


def redact_annotation(annotation: Any) -> Record:
    """
    Redact an annotation: its note is user-written, but may hold a
    credential the user pasted, so it goes through the text redactor.

    Args:
        annotation: AnnotationRead.

    Returns:
        The redacted annotation record.
    """

    record = as_record(annotation)
    record['note'] = redact_optional(record.get('note'))

    return record


def redact_intercept_item(item: Any) -> Record:
    """
    Redact a held intercept message, summary or detail.

    Args:
        item: InterceptItemSummary or InterceptItemDetail.

    Returns:
        The redacted item record, including its editable `raw_body`.
    """

    record = redact_flow(item)

    if record.get('headers'):
        record['headers'] = [list(pair) for pair in redact_headers(record['headers'])]

    body = record.get('body')
    mime = body.get('mime') if isinstance(body, dict) else None

    if body:
        record['body'] = redact_message_body(body)

    if record.get('raw_body'):
        record['raw_body'] = redact_message_body(record['raw_body'], mime)

    return record


def redact_route(route: Any) -> Any:
    """
    Redact a route of the checked code: its method and path are read as
    text, anything else in it is masked.
    """

    if not isinstance(route, dict):
        return redact_data(route, sensitive=True)

    return {
        name: redact_text(item) if name in ('method', 'path') and isinstance(item, str) else redact_data(item, sensitive=True)
        for name, item in route.items()
    }


def redact_code_place(code: Dict[str, Any]) -> Record:
    """
    Redact where in the checked source code a finding is. `code` is a
    one-time code anywhere else, so only the fields known to name a place
    are read as text; any other key, and a known one of another shape,
    stays masked.
    """

    shown: Record = {}

    for name, item in code.items():
        if name in ('place', 'file', 'commit') and isinstance(item, str):
            shown[name] = redact_text(item)
        elif name == 'line' and isinstance(item, int):
            shown[name] = item
        elif name == 'route':
            shown[name] = redact_route(item)
        elif name == 'routes' and isinstance(item, list):
            shown[name] = [redact_route(route) for route in item]
        else:
            shown[name] = redact_data(item, sensitive=True)

    return shown


def redact_evidence(evidence: Any) -> Any:
    """
    Redact the evidence of a finding, keeping the place in the source
    code it was read from.
    """

    shown = redact_data(evidence)

    if isinstance(evidence, dict) and isinstance(evidence.get('code'), dict):
        shown['code'] = redact_code_place(evidence['code'])

    return shown


def redact_finding(finding: Any) -> Record:
    """
    Redact a finding: its texts, affected URL, PoC and evidence.

    Args:
        finding: FindingRead.

    Returns:
        The redacted finding record.
    """

    record = as_record(finding)

    for field in ('description', 'affected_url', 'poc', 'remediation'):
        record[field] = redact_optional(record.get(field))

    if record.get('evidence') is not None:
        record['evidence'] = redact_evidence(record['evidence'])

    return record


def redact_scan(scan: Any) -> Record:
    """
    Redact a scan: configured headers, summary, progress and log.

    Args:
        scan: ScanRead or ScanDetail.

    Returns:
        The redacted scan record.
    """

    record = as_record(scan)

    for field in ('config', 'result_summary', 'progress'):
        if record.get(field):
            record[field] = redact_data(record[field], key=field)

    record['error_message'] = redact_optional(record.get('error_message'))

    if record.get('log'):
        record['log'] = redact_log(record['log'])

    return record


def redact_log(lines: List[Any]) -> List[Record]:
    """
    Redact scan log lines ({ts, level, text}).

    Args:
        lines: Log lines.

    Returns:
        New lines with masked text.
    """

    records = as_record(lines)

    for line in records:
        line['text'] = redact_text(line.get('text') or '')

    return records
