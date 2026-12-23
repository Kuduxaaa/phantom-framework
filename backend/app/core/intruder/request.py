"""
Raw HTTP requests rendered from a template.

A rendered template is parsed as an HTTP/1.x request: request line,
header lines and body. Lines may end with CRLF or LF; the body is kept
byte for byte. The request goes to the attack's endpoint (scheme, host,
port) unless the request target is an absolute URL, which then names the
destination. The Host header is sent as written; both the destination
host and the Host header host are what the scope check looks at.
"""

import re

from dataclasses import dataclass
from typing import List, Optional, Tuple
from urllib.parse import urlsplit

from app.core.scope import extract_host


Headers = List[Tuple[str, str]]

BODY_METHODS = frozenset({'POST', 'PUT', 'PATCH'})

TOKEN = re.compile(r"^[A-Za-z0-9!#$%&'*+.^_`|~-]{1,16}$")


class RequestError(ValueError):
    """
    Raised when rendered bytes are not an HTTP request.
    """


@dataclass(frozen=True)
class Endpoint:
    """
    Where a request is sent by default.

    Attributes:
        scheme: `http` or `https`.
        host: Host name or address, without brackets.
        port: TCP port.
    """

    scheme: str
    host:   str
    port:   int

    @property
    def origin(self) -> str:
        """
        `scheme://host[:port]`, the port only when it is not the default.
        """

        default = 443 if self.scheme == 'https' else 80
        host = f'[{self.host}]' if ':' in self.host else self.host

        return f'{self.scheme}://{host}' if self.port == default else f'{self.scheme}://{host}:{self.port}'


@dataclass(frozen=True)
class RawRequest:
    """
    A parsed request.

    Attributes:
        method: Request method as written.
        target: Request target as written.
        version: Protocol version from the request line.
        headers: Header pairs in order.
        body: Body bytes.
    """

    method:  str
    target:  str
    version: str
    headers: Headers
    body:    bytes


@dataclass(frozen=True)
class OutgoingRequest:
    """
    A request ready to send.

    Attributes:
        method: Request method.
        url: Absolute URL.
        headers: Header pairs to send.
        body: Body bytes.
        host: Destination host.
        host_header: Host named by the Host header, if there is one.
        target: Request target as written, None for an absolute one.
        version: Protocol version as written.
    """

    method:      str
    url:         str
    headers:     Headers
    body:        bytes
    host:        str
    host_header: Optional[str]
    target:      Optional[str] = None
    version:     str = 'HTTP/1.1'

    @property
    def named_hosts(self) -> List[str]:
        """
        Every other host the request names, all of which must be in scope:
        each Host header, and the destination a target such as
        `CONNECT host:port` asks a server to reach.
        """

        named = [value for name, value in self.headers if name.strip().lower() == 'host']

        if self.target is not None and (self.method.upper() == 'CONNECT' or ('://' in self.target and not self.target.startswith('/'))):
            named.append(self.target)

        return [host_of(value) or value for value in named]


def split_message(data: bytes) -> Tuple[bytes, bytes]:
    """
    Split a message into its head and body.

    Args:
        data: Request bytes.

    Returns:
        (head, body).
    """

    crlf = data.find(b'\r\n\r\n')
    lf = data.find(b'\n\n')

    if crlf >= 0 and (lf < 0 or crlf < lf):
        return data[:crlf], data[crlf + 4:]

    if lf >= 0:
        return data[:lf], data[lf + 2:]

    return data, b''


def parse_request(data: bytes) -> RawRequest:
    """
    Parse rendered request bytes.

    Args:
        data: Request bytes.

    Returns:
        RawRequest.

    Raises:
        RequestError: The request line or a header line is malformed.
    """

    head, body = split_message(data.lstrip(b'\r\n'))

    try:
        text = head.decode('utf-8')

    except UnicodeDecodeError as error:
        raise RequestError('The request head is not UTF-8 text') from error

    lines = text.replace('\r\n', '\n').split('\n')
    parts = lines[0].split(' ')

    if len(parts) < 2 or not parts[0] or not parts[1]:
        raise RequestError('The request line must be "METHOD target [version]"')

    method = parts[0]
    target = ' '.join(parts[1:-1]) if len(parts) > 2 else parts[1]
    version = parts[-1] if len(parts) > 2 else 'HTTP/1.1'

    if not TOKEN.match(method):
        raise RequestError(f'Invalid request method {parts[0]!r}')

    headers: Headers = []

    for line in lines[1:]:
        if not line:
            continue

        name, separator, value = line.partition(':')

        if not separator or not name.strip() or name != name.lstrip():
            raise RequestError(f'Invalid header line {line[:80]!r}')

        headers.append((name, value.strip(' \t')))

    return RawRequest(method, target, version, headers, body)


def header(headers: Headers, name: str) -> Optional[str]:
    """
    First value of a header.

    Args:
        headers: Header pairs.
        name: Lower-case name.

    Returns:
        The value or None.
    """

    return next((value for key, value in headers if key.lower() == name), None)


def with_length(raw: RawRequest) -> Headers:
    """
    A request's headers with one correct Content-Length: in the place of
    the first one written, or last. A request with a Transfer-Encoding of
    its own gets none unless it names one.
    """

    length = ('Content-Length', str(len(raw.body)))
    headers: Headers = []
    placed = False

    for name, value in raw.headers:
        if name.strip().lower() != 'content-length':
            headers.append((name, value))

        elif not placed:
            headers.append(length)
            placed = True

    framed = any(name.strip().lower() == 'transfer-encoding' for name, _ in raw.headers)

    if not placed and not framed and (raw.body or raw.method.upper() in BODY_METHODS):
        headers.append(length)

    return headers


def build_request(raw: RawRequest, endpoint: Endpoint, update_length: bool = True) -> OutgoingRequest:
    """
    Turn a parsed request into what is sent.

    Args:
        raw: Parsed request.
        endpoint: Default destination.
        update_length: Replace Content-Length with the real body length.

    Returns:
        OutgoingRequest.

    Raises:
        RequestError: The absolute target is not an http(s) URL.
    """

    target = raw.target
    absolute = target.lower().startswith(('http://', 'https://'))

    if absolute:
        url = target

        try:
            host = (urlsplit(url).hostname or '').lower()

        except ValueError as error:
            raise RequestError(f'Invalid absolute request target: {error}') from error

        if not host:
            raise RequestError('The absolute request target has no host')

    else:
        url = endpoint.origin + (target if target.startswith('/') else f'/{target}')
        host = endpoint.host.lower()

    headers = list(raw.headers)

    if update_length:
        headers = with_length(raw)

    return OutgoingRequest(raw.method, url, headers, raw.body, host, host_of(header(headers, 'host')), None if absolute else target, raw.version)


def host_of(value: Optional[str]) -> Optional[str]:
    """
    The host a Host header names.

    Args:
        value: Header value, or None without the header.

    Returns:
        The normalised host, the value itself when it names no host (so
        the scope check refuses it), or None without the header.
    """

    if value is None:
        return None

    try:
        host = extract_host(value)

    except ValueError:
        host = ''

    return host or value
