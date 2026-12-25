"""
Sending a URL exactly as it was written.

httpx resolves dot segments and re-encodes the path when it parses a URL,
so `/files/../../etc/passwd` would leave as `/etc/passwd` and a path
traversal would never reach the target. Clients that send what a
researcher typed pass `as_typed(url)` as the request's extensions and
keep `send_as_typed` as their last request hook: it puts the written
target back just before the request leaves.

The parsed URL is still what scope checks and redirects work with, and a
redirect hop is sent as the server's Location says.
"""

from typing import Dict, List, Tuple

import httpx


TYPED_URL = 'phantom.typed_url'


def wire_target(url: str) -> str:
    """
    The request target of an absolute URL, as written.

    Only what cannot stand in a request line (spaces, controls and
    non-ASCII characters) is percent-encoded. The fragment is dropped.

    Args:
        url: Absolute URL.

    Returns:
        Path and query, starting with a slash.
    """

    rest = url.split('://', 1)[-1].split('#', 1)[0]
    cuts = [index for index in (rest.find('/'), rest.find('?')) if index >= 0]
    target = rest[min(cuts):] if cuts else '/'

    if not target.startswith('/'):
        target = f'/{target}'

    return sendable(target)


def sendable(target: str) -> str:
    """
    A request target with only what cannot stand in a request line
    percent-encoded.
    """

    return ''.join(char if '!' <= char <= '~' else ''.join(f'%{byte:02X}' for byte in char.encode('utf-8', 'replace')) for char in target)


def raw_pairs(headers: httpx.Headers) -> List[Tuple[str, str]]:
    """
    Response headers in order with the names spelled as the server sent
    them (httpx gives them in lower case).
    """

    return [(name.decode('ascii', 'replace'), value.decode(headers.encoding, 'replace')) for name, value in headers.raw]


def split_target(url: str) -> Tuple[str, str]:
    """
    The path and the query of an absolute URL, as written.

    Args:
        url: Absolute URL.

    Returns:
        (path, query); the query is empty when there is none.
    """

    path, _, query = wire_target(url).partition('?')

    return path, query


def sent_target(url: str) -> Tuple[str, str]:
    """
    The path and the query of an address that was sent with its target as
    typed. A `#` was part of that target, so it is kept.

    Args:
        url: Absolute URL.

    Returns:
        (path, query); the query is empty when there is none.
    """

    rest = url.split('://', 1)[-1]
    cuts = [index for index in (rest.find(mark) for mark in '/?#') if index >= 0]
    path, _, query = (rest[min(cuts):] if cuts else '/').partition('?')

    return path or '/', query


class WrittenURL(httpx.URL):
    """
    A URL whose request target is the written one.
    """

    def __init__(self, url: httpx.URL, target: bytes):
        super().__init__(url)

        self._target = target

    @property
    def raw_path(self) -> bytes:
        return self._target


def as_typed(url: str) -> Dict[str, str]:
    """
    The request extensions that make `send_as_typed` keep a URL.
    """

    return {TYPED_URL: url}


async def send_as_typed(request: httpx.Request) -> None:
    """
    Request hook: send the target as written. The mark is taken off, so a
    redirect following this request goes where it points.
    """

    typed = request.extensions.pop(TYPED_URL, None)

    if typed is not None:
        request.url = WrittenURL(request.url, wire_target(typed).encode('ascii'))
