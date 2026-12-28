"""
Build one HAR 1.2 entry from a prepared exchange.

The exchange is already decoded and redacted as the export decided;
building only maps fields. `_phantom` carries what HAR has no field for
(flow id, source, scope, bookmark, tag names, truncation), and a
`comment` says in words when a body is incomplete.
"""

from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from http import HTTPStatus
from typing import Any, Dict, List, Optional, Tuple

from app.core.har.body import HarBody, text_fields
from app.core.har.fields import form_params, header, name_values, query_string, request_cookies, response_cookies


Pairs = List[Tuple[str, str]]

FORM_TYPE = 'application/x-www-form-urlencoded'


@dataclass(frozen=True)
class HarExchange:
    """
    One flow, ready to be written as a HAR entry.

    Attributes:
        url: Request URL as written (redacted when the export redacts).
        query: Query string of `url`, without `?`.
        method: HTTP method.
        http_version: Protocol version, e.g. `HTTP/1.1`.
        request_headers: Request header pairs as written.
        request_body: Request body, or None.
        status_code: Response status, None when there was no response.
        response_headers: Response header pairs as written.
        response_body: Response body, or None.
        finished_at: When the flow was recorded.
        duration_ms: Time to the end of the response, if measured.
        phantom: The `_phantom` field.
        websocket_messages: `_webSocketMessages` of a WebSocket session
            (`app.core.har.websocket`), None for an HTTP exchange.
    """

    url:                str
    query:              Optional[str]
    method:             str
    http_version:       Optional[str]
    request_headers:    Pairs
    request_body:       Optional[HarBody]
    status_code:        Optional[int]
    response_headers:   Pairs
    response_body:      Optional[HarBody]
    finished_at:        Optional[datetime]
    duration_ms:        Optional[int]
    phantom:            Dict[str, Any] = field(default_factory=dict)
    websocket_messages: Optional[List[Dict[str, Any]]] = None


def timestamp(moment: Optional[datetime]) -> str:
    """
    A HAR `startedDateTime`: ISO 8601 in UTC with milliseconds, or with
    microseconds when the time has them, so a round trip keeps it exactly.

    Args:
        moment: Time, naive values are read as UTC.

    Returns:
        For example `2026-11-27T10:00:00.000Z`.
    """

    moment = moment or datetime.now(timezone.utc)

    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)

    precision = 'microseconds' if moment.microsecond % 1000 else 'milliseconds'

    return moment.astimezone(timezone.utc).isoformat(timespec=precision).replace('+00:00', 'Z')


def status_text(code: Optional[int]) -> str:
    """
    Reason phrase of a status code (the stored flow keeps only the code).
    """

    try:
        return HTTPStatus(code).phrase if code else ''

    except ValueError:
        return ''


def post_data(body: Optional[HarBody]) -> Optional[Dict[str, Any]]:
    """
    The request's `postData` when body content is available.
    """

    if body is None or body.omitted:
        return None

    content = text_fields(body.data, body.mime)
    params = form_params(content['text']) if body.mime == FORM_TYPE and 'encoding' not in content else []

    return {'mimeType': body.mime, 'params': params, **content}


def response_content(body: Optional[HarBody], mime: str) -> Dict[str, Any]:
    """
    The response's `content`.
    """

    if body is None:
        return {'size': 0, 'mimeType': mime}

    if body.omitted:
        return {'size': 0, 'mimeType': body.mime}

    return {'size': len(body.data), 'mimeType': body.mime, **text_fields(body.data, body.mime)}


def body_note(side: str, body: Optional[HarBody]) -> Optional[str]:
    """
    Words explaining why a body is incomplete, if it is.
    """

    if body is None or not body.incomplete:
        return None

    if body.omitted:
        return f'{side} body omitted because it could not be decoded for redaction'

    if body.truncated:
        return f'{side} body truncated by the capture body limit ({body.size:,} bytes on the wire)'

    if body.clipped:
        return f'{side} body clipped by this export'

    return f'{side} body decoding stopped at its output limit'


def build_entry(exchange: HarExchange) -> Dict[str, Any]:
    """
    One HAR entry.

    Args:
        exchange: Prepared flow.

    Returns:
        HAR 1.2 entry with a `_phantom` field.
    """

    duration = max(exchange.duration_ms or 0, 0)
    started = (exchange.finished_at or datetime.now(timezone.utc)) - timedelta(milliseconds=duration)
    version = exchange.http_version or 'HTTP/1.1'
    request = exchange.request_body
    response = exchange.response_body
    mime = header(exchange.response_headers, 'content-type') or 'x-unknown'

    entry: Dict[str, Any] = {
        'startedDateTime': timestamp(started),
        'time':            duration,
        'request':         {
            'method':      exchange.method,
            'url':         exchange.url,
            'httpVersion': version,
            'cookies':     request_cookies(exchange.request_headers),
            'headers':     name_values(exchange.request_headers),
            'queryString': query_string(exchange.query),
            'headersSize': -1,
            'bodySize':    request.size if request else 0,
        },
        'response':        {
            'status':      exchange.status_code or 0,
            'statusText':  status_text(exchange.status_code),
            'httpVersion': version if exchange.status_code else '',
            'cookies':     response_cookies(exchange.response_headers),
            'headers':     name_values(exchange.response_headers),
            'content':     response_content(response, mime),
            'redirectURL': header(exchange.response_headers, 'location') or '',
            'headersSize': -1,
            'bodySize':    response.size if response else (0 if exchange.status_code else -1),
        },
        'cache':           {},
        'timings':         {'send': 0, 'wait': duration, 'receive': 0},
        '_phantom':        exchange.phantom,
    }

    if exchange.websocket_messages is not None:
        entry['_resourceType'] = 'websocket'
        entry['_webSocketMessages'] = exchange.websocket_messages

    data = post_data(request)

    if data is not None:
        entry['request']['postData'] = data

    notes = [note for note in (body_note('Request', request), body_note('Response', response)) if note]

    if notes:
        entry['comment'] = '; '.join(notes)

    if response is not None and response.incomplete:
        entry['response']['content']['comment'] = body_note('Response', response)

    return entry
