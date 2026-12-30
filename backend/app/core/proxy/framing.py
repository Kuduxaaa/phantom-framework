"""
HTTP/1.x message framing helpers.

Used by the handler when it relays raw HTTP/1.x inside a CONNECT tunnel and
when it re-serialises a message edited in intercept. Framing headers
(Content-Length, Transfer-Encoding) of an edited message are always
recomputed: a replaced body is sent with a fresh Content-Length and without
chunked encoding; a body that could not be buffered keeps its original
framing headers, whatever the edit contained.
"""

from dataclasses import dataclass, field
from typing import List, Literal, Optional
from urllib.parse import urlsplit

from app.core.proxy.capture import Headers


Framing = Literal['chunked', 'length', 'close', 'none']

FRAMING_HEADERS = frozenset({'content-length', 'transfer-encoding'})


@dataclass
class BufferedBody:
    """
    A message body read ahead so it can be held.

    Attributes:
        framing: How the body is delimited on the wire.
        data: Body bytes read so far, transfer framing removed.
        complete: True when the whole body was read; False when it exceeds
            the body limit and the rest is still on the wire.
        remaining: Unread bytes of a Content-Length body, or of the chunk
            an incomplete chunked body was cut in.
        trailers: Raw trailer lines of a complete chunked body.
    """

    framing:   Framing
    data:      bytes = b''
    complete:  bool = True
    remaining: int = 0
    trailers:  List[bytes] = field(default_factory=list)


def header_has(headers: Headers, name: str, token: str) -> bool:
    """
    Check whether a header contains a token (case-insensitive).

    Args:
        headers: Parsed headers.
        name: Lower-case header name.
        token: Lower-case token to look for.

    Returns:
        True if any header with that name contains the token.
    """

    return any(key.lower() == name and token in value.lower() for key, value in headers)


def content_length(headers: Headers, default: int = 0) -> int:
    """
    Read the Content-Length header.

    Args:
        headers: Parsed headers.
        default: Value when the header is absent or invalid.

    Returns:
        Declared body length.
    """

    for key, value in headers:
        if key.lower() == 'content-length':
            try:
                return max(0, int(value))

            except ValueError:
                return default

    return default


def allows_body(status_code: int, method: str) -> bool:
    """
    Whether a response carries a body.

    Args:
        status_code: Response status.
        method: Method of the request it answers.

    Returns:
        False for 1xx, 204, 304 and responses to HEAD.
    """

    return status_code >= 200 and status_code not in (204, 304) and method.upper() != 'HEAD'


def request_framing(headers: Headers) -> Framing:
    """
    How a request body is delimited.

    Args:
        headers: Request headers.

    Returns:
        'chunked', 'length' or 'none' (no body).
    """

    if header_has(headers, 'transfer-encoding', 'chunked'):
        return 'chunked'

    if content_length(headers, default=-1) >= 0:
        return 'length'

    return 'none'


def response_framing(headers: Headers, has_body: bool) -> Framing:
    """
    How a response body is delimited.

    Args:
        headers: Response headers.
        has_body: Whether the response carries a body at all.

    Returns:
        'chunked', 'length', 'close' (until the connection closes) or 'none'.
    """

    if not has_body:
        return 'none'

    if header_has(headers, 'transfer-encoding', 'chunked'):
        return 'chunked'

    if content_length(headers, default=-1) >= 0:
        return 'length'

    return 'close'


def reframe_headers(headers: Headers, original: Headers, body: Optional[bytes]) -> Headers:
    """
    Replace the framing headers of an edited message.

    Header order and duplicates are kept; the framing headers take the
    position of the first framing header of the edit, or go last.

    Args:
        headers: Headers of the edited message.
        original: Headers of the message as received.
        body: The replacement body, or None when the original body is
            relayed in its original framing.

    Returns:
        Headers to send.
    """

    kept: Headers = []
    position: Optional[int] = None

    for name, value in headers:
        if name.lower() in FRAMING_HEADERS:
            position = len(kept) if position is None else position

            continue

        kept.append((name, value))

    original_framing = [(name, value) for name, value in original if name.lower() in FRAMING_HEADERS]

    if body is None:
        framing = original_framing

    elif body or original_framing:
        framing = [('Content-Length', str(len(body)))]

    else:
        framing = []

    position = len(kept) if position is None else position

    return kept[:position] + framing + kept[position:]


def strip_header(headers: Headers, name: str) -> Headers:
    """
    Remove every header with a name.

    Args:
        headers: Header pairs.
        name: Lower-case header name.

    Returns:
        Remaining headers in order.
    """

    return [(key, value) for key, value in headers if key.lower() != name]


def origin_form(url: str) -> str:
    """
    Request target for a request sent inside a tunnel.

    Args:
        url: Absolute URL.

    Returns:
        Path and query, e.g. '/search?q=1'.
    """

    parts = urlsplit(url)
    query = f'?{parts.query}' if parts.query else ''

    return f'{parts.path or "/"}{query}'


def _encode(text: str) -> bytes:
    """
    Encode a header line; latin-1 when possible, as received.

    Args:
        text: Line without CRLF.

    Returns:
        Encoded bytes.
    """

    try:
        return text.encode('latin-1')

    except UnicodeEncodeError:
        return text.encode('utf-8')


def encode_head(start_line: str, headers: Headers) -> bytes:
    """
    Serialise a start line and headers, including the blank line.

    Args:
        start_line: Request or status line without CRLF.
        headers: Header pairs.

    Returns:
        Wire bytes.
    """

    lines = [_encode(start_line)]
    lines.extend(_encode(f'{name}: {value}') for name, value in headers)

    return b'\r\n'.join(lines) + b'\r\n\r\n'


def chunk(data: bytes) -> bytes:
    """
    Frame bytes as one chunk of a chunked body.

    Args:
        data: Non-empty chunk data.

    Returns:
        Size line, data and CRLF.
    """

    return b'%x\r\n%s\r\n' % (len(data), data)


def error_response(reason: str, status: str = '502 Bad Gateway') -> bytes:
    """
    A complete plain-text error response that closes the connection.

    Args:
        reason: Body text.
        status: Status code and reason phrase.

    Returns:
        Wire bytes.
    """

    body = reason.encode('utf-8')

    head = encode_head(f'HTTP/1.1 {status}', [
        ('Content-Type',   'text/plain; charset=utf-8'),
        ('Content-Length', str(len(body))),
        ('Connection',     'close'),
    ])

    return head + body
