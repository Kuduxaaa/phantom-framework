"""
Deterministic duplicate keys for findings (`docs/guides/findings.md`,
"Duplicates").

Two findings are candidates when they are on the same target, come from
the same signature (or, recorded by hand, carry the same title once case
and spacing are ignored), and point at the same place: the same URL once
scheme and host case, default ports, a trailing slash and query values
are ignored (query parameter names still count), and the same parameter.
Nothing is merged on this basis alone; a person confirms every merge.
"""

import hashlib
import re

from dataclasses import dataclass
from typing import Optional
from urllib.parse import parse_qsl, urlsplit

from app.core.scope_patterns import join_port


DEFAULT_PORTS = {'http': 80, 'https': 443}


@dataclass(frozen=True)
class DuplicateKey:
    """
    What two findings must share to be duplicate candidates.

    Attributes:
        target_id: The target.
        source: `signature:<id>` or `title:<normalised title>`.
        place: The normalised URL.
        parameter: The parameter, lower case, or empty.
    """

    target_id: int
    source:    str
    place:     str
    parameter: str

    @property
    def digest(self) -> str:
        """
        A short stable identifier of the key.
        """

        text = '\x1f'.join((str(self.target_id), self.source, self.place, self.parameter))

        return hashlib.sha256(text.encode('utf-8')).hexdigest()[:16]

    @property
    def reason(self) -> str:
        """
        Why findings with this key are candidates, in words.
        """

        what = 'signature' if self.source.startswith('signature:') else 'title'
        where = 'URL and parameter' if self.parameter else 'URL'

        return f'Same target, {what} and {where}'


def normal_title(title: str) -> str:
    return re.sub(r'\s+', ' ', title or '').strip().lower()


def normal_url(url: Optional[str]) -> str:
    """
    A URL with what does not change the place it names removed: scheme
    and host case, a default port, a trailing slash, query values and
    the fragment. Parameter names are kept, sorted and unique.
    """

    if not url:
        return ''

    try:
        parts = urlsplit(url.strip())
        port = parts.port
    except ValueError:
        return url.strip().lower()

    scheme = parts.scheme.lower()
    host = (parts.hostname or '').lower()

    if port is not None and DEFAULT_PORTS.get(scheme) != port:
        host = join_port(host, port)

    path = parts.path or '/'

    if len(path) > 1:
        path = path.rstrip('/') or '/'

    names = sorted({name for name, _ in parse_qsl(parts.query, keep_blank_values=True)})
    query = '?' + '&'.join(names) if names else ''

    return f'{scheme}://{host}{path}{query}'


def duplicate_key(target_id: int, signature_id: Optional[int], title: str, url: Optional[str], parameter: Optional[str]) -> DuplicateKey:
    """
    The duplicate key of one finding.
    """

    source = f'signature:{signature_id}' if signature_id is not None else f'title:{normal_title(title)}'

    return DuplicateKey(target_id=target_id, source=source, place=normal_url(url), parameter=(parameter or '').strip().lower())
