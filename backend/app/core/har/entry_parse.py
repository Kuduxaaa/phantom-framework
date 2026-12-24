"""
Turn one raw HAR entry into the values of a stored flow.

Nothing in an entry is executed or fetched: it is checked and copied.
Bodies are read from `text` (base64 when `encoding` says so) and kept up
to the capture body limit exactly like captured traffic, with the
original size and the truncation flag recorded.
"""

from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlencode

from app.core.har import message_parse as check
from app.core.har.body import read_text
from app.core.har.fields import header
from app.core.har.websocket_parse import ImportedFrame, WsImportLimits, entry_messages
from app.core.proxy.content import media_type


NO_RESPONSE = 'No response was recorded in the HAR file'


@dataclass(frozen=True)
class StoredBody:
    """
    A body as a flow stores it.

    Attributes:
        data: Kept bytes (at most the body limit).
        size: Size on the wire.
        truncated: Only the start of the body is kept.
    """

    data:      bytes
    size:      int
    truncated: bool


@dataclass(frozen=True)
class ImportedEntry:
    """
    One valid HAR entry.

    Attributes:
        target: Scheme, host, port, path and query.
        method: HTTP method.
        http_version: Protocol version.
        request_headers: Ordered [name, value] pairs.
        request: Request body.
        status_code: Status, None when there was no response.
        response_headers: Ordered [name, value] pairs.
        response: Response body.
        mime_type: Response media type.
        started_at: When the request started (UTC).
        duration_ms: Total time, if recorded.
        error: Why there is no response, if there is none.
        intercepted: A Phantom export marked the flow as intercepted.
        edited: A Phantom export marked the flow as edited.
        websocket: Messages of a WebSocket handshake (`_webSocketMessages`,
            or an empty list for a 101 websocket upgrade without them);
            None for an HTTP exchange.
    """

    target:           check.Target
    method:           str
    http_version:     Optional[str]
    request_headers:  List[List[str]]
    request:          StoredBody
    status_code:      Optional[int]
    response_headers: List[List[str]]
    response:         StoredBody
    mime_type:        Optional[str]
    started_at:       datetime
    duration_ms:      Optional[int]
    error:            Optional[str]
    intercepted:      bool = False
    edited:           bool = False
    websocket:        Optional[List[ImportedFrame]] = None

    @property
    def kind(self) -> str:
        """
        'websocket' for a WebSocket handshake, else 'http'.
        """

        return 'http' if self.websocket is None else 'websocket'

    @property
    def finished_at(self) -> datetime:
        """
        When the flow ended, which is when Phantom records a flow.
        """

        return self.started_at + timedelta(milliseconds=self.duration_ms or 0)

    @property
    def url(self) -> str:
        """
        The request URL rebuilt from its parts.
        """

        default = 443 if self.target.scheme == 'https' else 80
        host = f'[{self.target.host}]' if ':' in self.target.host else self.target.host
        netloc = host if self.target.port == default else f'{host}:{self.target.port}'
        query = f'?{self.target.query}' if self.target.query else ''

        return f'{self.target.scheme}://{netloc}{self.target.path}{query}'


def stored(data: bytes, wire_size: Any, limit: int, marked: bool) -> StoredBody:
    """
    Keep a body up to the limit.

    Args:
        data: Body bytes from the HAR file.
        wire_size: The HAR `bodySize`, if any.
        limit: Capture body limit.
        marked: The source already marked the body as truncated.

    Returns:
        StoredBody.
    """

    declared = isinstance(wire_size, int) and not isinstance(wire_size, bool) and wire_size > 0
    size = wire_size if declared else len(data)

    if len(data) > limit:
        return StoredBody(data[:limit], max(size, len(data)), True)

    return StoredBody(data, size, marked)


def request_bytes(request: Dict[str, Any]) -> bytes:
    """
    Bytes of the request body: `postData.text`, or its `params` encoded
    as a form when a producer wrote only those.
    """

    data = request.get('postData')

    if data is None:
        return b''

    data = check.mapping(data, 'request.postData')

    if data.get('text') is None and isinstance(data.get('params'), list):
        params = [(item.get('name', ''), item.get('value', '')) for item in data['params'] if isinstance(item, dict)]

        return urlencode([(str(name), str(value)) for name, value in params]).encode('utf-8')

    return read_text(data.get('text'), data.get('encoding'), 'request')


def phantom_flags(entry: Dict[str, Any]) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    """
    The entry's `_phantom` field and its truncation flags, empty for
    files from other tools.
    """

    phantom = entry.get('_phantom') if isinstance(entry.get('_phantom'), dict) else {}
    truncated = phantom.get('truncated') if isinstance(phantom.get('truncated'), dict) else {}

    return phantom, truncated


def no_response_error(entry: Dict[str, Any], response: Dict[str, Any], phantom: Dict[str, Any]) -> str:
    """
    Why an entry has no response: Phantom's error, a browser's `_error`,
    or a generic reason.
    """

    for value in (phantom.get('error'), entry.get('_error'), response.get('_error')):
        if isinstance(value, str) and value:
            return value[:2000]

    return NO_RESPONSE


def response_mime(headers: List[List[str]], content: Dict[str, Any]) -> Optional[str]:
    """
    Response media type from Content-Type, else from `content.mimeType`.
    """

    declared = content.get('mimeType') if isinstance(content.get('mimeType'), str) else None
    mime = media_type(header(headers, 'content-type')) or media_type(declared)

    return None if mime in (None, 'x-unknown') else mime[:255]


def parse_entry(raw: Any, body_limit: int, ws_limits: Optional[WsImportLimits] = None) -> ImportedEntry:
    """
    Validate one HAR entry.

    Args:
        raw: Entry from `log.entries`.
        body_limit: Bytes kept per body (`PROXY_BODY_LIMIT`).
        ws_limits: Bounds of imported WebSocket messages; the defaults
            when None.

    Returns:
        ImportedEntry.

    Raises:
        EntryError: The entry is not valid; the message is the reason.
    """

    entry = check.mapping(raw, 'entry')
    request = check.mapping(entry.get('request'), 'request')
    response = check.mapping(entry.get('response'), 'response')
    content = response.get('content') if response.get('content') is not None else {}
    content = check.mapping(content, 'response.content')
    phantom, truncated = phantom_flags(entry)

    status_code = check.status(response.get('status'))
    response_headers = check.headers(response.get('headers'), 'response.headers')
    response_data = read_text(content.get('text'), content.get('encoding'), 'response')

    return ImportedEntry(
        target           = check.target(request.get('url')),
        method           = check.method(request.get('method')),
        http_version     = check.version(request.get('httpVersion')),
        request_headers  = check.headers(request.get('headers'), 'request.headers'),
        request          = stored(request_bytes(request), request.get('bodySize'), body_limit, truncated.get('request') is True),
        status_code      = status_code,
        response_headers = response_headers,
        response         = stored(response_data, response.get('bodySize'), body_limit, truncated.get('response') is True),
        mime_type        = response_mime(response_headers, content),
        started_at       = check.started(entry.get('startedDateTime')),
        duration_ms      = check.milliseconds(entry.get('time')),
        error            = None if status_code else no_response_error(entry, response, phantom),
        intercepted      = phantom.get('intercepted') is True,
        edited           = phantom.get('edited') is True,
        websocket        = entry_messages(entry, status_code, response_headers, ws_limits or WsImportLimits(body_limit)),
    )
