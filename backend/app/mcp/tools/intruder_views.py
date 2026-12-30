"""
What an agent sees of attacks and their results.

Attacks and results go through the MCP redaction policy like flows:

- the template is a raw request and is redacted as text (cookie,
  authorization and token values masked), position base values too;
- payload sets and matchers are redacted as data;
- a payload taken from a collection item lifted from captured traffic
  (`captured`) is masked whole, like the item itself in
  `payload_items_list`; other payloads have credential formats masked;
- URLs, errors, headers and bodies of results are redacted like a flow,
  bodies before they are clipped.

With the `reveal` policy everything is returned as stored.
"""

from typing import Any, Dict, Iterable, List

from app.core.exceptions import InvalidValueError
from app.core.intruder.captured import captured_values, mask_captured
from app.core.redaction import placeholder, redact_data, redact_headers, redact_message_body, redact_text, redact_url
from app.mcp.disclosure import Disclosure
from app.core.redaction.restore import PLACEHOLDER
from app.mcp.tools.flow_views import clipped_body


def payload_record(payload: Dict[str, Any], reveal: bool) -> Dict[str, Any]:
    """
    One result payload for an agent.
    """

    value = payload.get('value') or ''

    if reveal or not value:
        return payload

    masked = placeholder(value, 'captured') if payload.get('captured') else redact_text(value)

    return {**payload, 'value': masked}


def attack_result(attack: Any, disclosure: Disclosure) -> Dict[str, Any]:
    """
    An attack (summary or with configuration) for an agent.
    """

    record = attack.model_dump(mode='json')

    if disclosure.reveal:
        return {**record, **disclosure.marker}

    if record.get('error'):
        record['error'] = redact_text(record['error'])

    if 'template' in record:
        record['template'] = redact_text(record['template'])
        record['positions'] = [{**item, 'base': redact_text(item['base'])} for item in record['positions']]
        record['payload_sets'] = redact_data(record['payload_sets'])
        record['matchers'] = redact_data(record['matchers'])

    return {**record, **disclosure.marker}


def row_result(row: Dict[str, Any], disclosure: Disclosure) -> Dict[str, Any]:
    """
    A result row (summary fields) for an agent.
    """

    captured = captured_values(row.get('payloads') or [])
    row['payloads'] = [payload_record(item, disclosure.reveal) for item in row.get('payloads') or []]

    if disclosure.reveal:
        return row

    row['url'] = redact_url(mask_captured(row['url'], captured))

    if row.get('error'):
        row['error'] = redact_text(mask_captured(row['error'], captured))

    return row


def detail_result(detail: Any, disclosure: Disclosure, limit: int) -> Dict[str, Any]:
    """
    A result with request and response for an agent, bodies redacted and
    then clipped to `limit` characters.
    """

    raw = detail.model_dump(mode='json')
    captured = [] if disclosure.reveal else captured_values(raw.get('payloads') or [])
    record = row_result(raw, disclosure)

    for field in ('request_headers', 'response_headers'):
        if not disclosure.reveal and record.get(field):
            pairs = [(name, mask_captured(value, captured)) for name, value in record[field]]
            record[field] = [list(pair) for pair in redact_headers(pairs)]

    for field in ('request_body', 'response_body'):
        body = record.get(field)

        if body and not disclosure.reveal:
            if body.get('encoding') == 'utf-8':
                body['content'] = mask_captured(body['content'], captured)

            body = redact_message_body(body)

        record[field] = clipped_body(body, limit)

    return {**record, **disclosure.marker}


def refuse_masked(texts: Iterable[str]) -> None:
    """
    Refuse configuration that still carries a redaction placeholder, so a
    masked value can never be sent as a payload.

    Raises:
        InvalidValueError: A text contains a placeholder.
    """

    found: List[str] = [text for text in texts if text and PLACEHOLDER.search(text)]

    if found:
        raise InvalidValueError(
            'The attack still contains masked values; pass flow_id to build the template from the stored request, '
            'or replace the placeholders',
            details = {'fields': len(found)},
        )
