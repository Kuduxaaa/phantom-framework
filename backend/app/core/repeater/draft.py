"""
A tab's draft turned into the request that is sent.

A draft is raw HTTP/1.x text (request line, headers, blank line, body;
CRLF or LF line endings) and a target: a scheme and, optionally, a host
and port. The destination is, in order:

- the request target itself when it is an absolute `http(s)://` URL;
- the draft's host and port (the port defaults to the scheme's);
- the host and port named by the Host header.

Parsing and Content-Length handling are shared with Intruder
(`app.core.intruder.request`), so both tools send a raw request the same
way. The Host header is sent as written. The body is kept byte for byte,
except that a chunked body typed with LF gets the CRLF its chunks need.
"""

from dataclasses import dataclass, replace
from typing import Optional
from urllib.parse import urlsplit

from app.core.intruder.request import Endpoint, OutgoingRequest, RawRequest, RequestError, build_request, header, parse_request
from app.core.repeater.limits import MAX_LINE_CHARS


@dataclass(frozen=True)
class Draft:
    """
    What a tab would send.

    Attributes:
        raw: Raw request text.
        scheme: `http` or `https`.
        host: Target host, or None to use the Host header.
        port: Target port, or None for the scheme's default.
    """

    raw:    str
    scheme: str
    host:   Optional[str] = None
    port:   Optional[int] = None


def default_port(scheme: str) -> int:
    """
    443 for https, 80 otherwise.
    """

    return 443 if scheme == 'https' else 80


def is_absolute(target: str) -> bool:
    """
    Whether a request target is an absolute http(s) URL.
    """

    return target.lower().startswith(('http://', 'https://'))


def endpoint_of(draft: Draft, parsed: RawRequest) -> Endpoint:
    """
    Where a relative request target is sent.

    Args:
        draft: The draft.
        parsed: Its parsed request.

    Returns:
        Endpoint.

    Raises:
        RequestError: No host is given anywhere, or the Host header is
            not a host and port.
    """

    fallback = default_port(draft.scheme)

    if draft.host:
        return Endpoint(draft.scheme, draft.host.strip('[]').lower(), draft.port or fallback)

    if is_absolute(parsed.target):
        return Endpoint(draft.scheme, '', fallback)

    value = header(parsed.headers, 'host')

    if not value:
        raise RequestError('Give a target host, an absolute URL or a Host header')

    try:
        parts = urlsplit(f'//{value.strip()}')
        host = (parts.hostname or '').lower()
        port = parts.port

    except ValueError as error:
        raise RequestError(f'The Host header is not a host and port: {error}') from error

    if not host:
        raise RequestError('The Host header names no host')

    return Endpoint(draft.scheme, host, port or fallback)


def typed_chunks(parsed: RawRequest) -> RawRequest:
    """
    A chunked body typed by hand with the line ends it needs: an editor
    writes LF, and chunk lines end with CRLF. A body that already holds
    a CR is sent as it is.
    """

    chunked = any(name.strip().lower() == 'transfer-encoding' for name, _ in parsed.headers)

    if not chunked or b'\r' in parsed.body:
        return parsed

    return replace(parsed, body=parsed.body.replace(b'\n', b'\r\n'))


def outgoing(draft: Draft, update_length: bool = True) -> OutgoingRequest:
    """
    The request a draft sends.

    Args:
        draft: The draft.
        update_length: Replace Content-Length with the real body length.

    Returns:
        OutgoingRequest with an absolute URL.

    Raises:
        RequestError: The draft is not a valid request or has no target.
    """

    if not draft.raw.strip():
        raise RequestError('The request is empty')

    parsed = typed_chunks(parse_request(draft.raw.encode('utf-8')))

    return build_request(parsed, endpoint_of(draft, parsed), update_length)


def request_line(raw: str) -> str:
    """
    The first non-empty line of a draft, cut for summaries.

    Args:
        raw: Raw request text.

    Returns:
        The request line, or an empty string.
    """

    for line in raw[:MAX_LINE_CHARS * 4].splitlines():
        if line.strip():
            return line.strip()[:MAX_LINE_CHARS]

    return ''
