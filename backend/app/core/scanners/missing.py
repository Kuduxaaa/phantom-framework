"""
Addresses a scan already knows are not there.

Thousands of signatures ask for the same few addresses (`/wp-login.php`,
`/.env`), and a signature with a payload list asks for one address once
per payload. When the site has answered 404 for a method and a path, the
same answer is what the next request to it would get, so the scanner
gives that answer back without sending anything.

A path that has answered with anything else is a page of the site: a 404
from it says something about the input, not that the page is missing, so
it is never remembered. The paths the crawler found start as pages.
"""

import hashlib

from typing import Any, Dict, Iterable, Optional, Set, Tuple
from urllib.parse import urlsplit


MISSING_STATUS = 404

MAX_REMEMBERED = 20000

MAX_BODY_CHARS = 32 * 1024


Place = Tuple[str, str]

Key = Tuple[str, str, str]


def place_of(url: str) -> Place:
    """
    The host (with its port) and the path of an address, without its query.
    """

    parts = urlsplit(url)

    return parts.netloc.lower(), parts.path or '/'


class MissingPaths:
    """
    What one scan has learned is missing, shared by its signatures.

    Attributes:
        spared: Requests answered from memory instead of being sent.
    """

    def __init__(self, base_url: str = '', pages: Iterable[str] = ()):
        """
        Args:
            base_url: Address the scan starts from.
            pages: Paths the crawler found, with or without a query.
        """

        host = urlsplit(base_url).netloc.lower()

        self.spared = 0
        self._pages: Set[Place] = {(host, urlsplit(path).path or '/') for path in pages if isinstance(path, str) and path.startswith('/')}
        self._missing: Dict[Key, Dict[str, Any]] = {}
        self._answers: Dict[str, Dict[str, Any]] = {}

    def __len__(self) -> int:
        return len(self._missing)

    def answer(self, method: str, url: str) -> Optional[Dict[str, Any]]:
        """
        The 404 this method and path already got, or None when the
        request has to be sent.
        """

        known = self._missing.get((method.upper(), *place_of(url)))

        if known is None:
            return None

        self.spared += 1

        return {**known, 'url': url, 'replayed': True}

    def learn(self, method: str, url: str, response: Dict[str, Any]) -> None:
        """
        Take in an answer the site gave.

        Args:
            method: Request method.
            url: Address that was asked for.
            response: Response dictionary of the HTTP client.
        """

        status = response.get('status_code')
        place = place_of(url)

        if not status or response.get('replayed'):
            return

        if status != MISSING_STATUS:
            if place not in self._pages:
                self._pages.add(place)

                for key in [key for key in self._missing if key[1:] == place]:
                    del self._missing[key]

            return

        body = response.get('body')

        if place in self._pages or len(self._missing) >= MAX_REMEMBERED or (isinstance(body, str) and len(body) > MAX_BODY_CHARS):
            return

        digest = hashlib.sha1(repr((status, body, sorted((response.get('headers') or {}).items()))).encode('utf-8', 'replace')).hexdigest()

        self._missing.setdefault((method.upper(), *place), self._answers.setdefault(digest, response))
