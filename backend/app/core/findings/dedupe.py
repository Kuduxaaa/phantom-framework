"""
Deterministic duplicate keys for findings (`docs/guides/findings.md`,
"Duplicates").

Two findings are candidates when they are on the same target, are the
same weakness, and point at the same place. The weakness is the CWE when
both carry one, so a signature and the agent reporting one bug under
different titles still group; without a CWE it falls back to the same
signature, or to the same title once case and spacing are ignored. The
place is the same URL once scheme and host case, default ports, a trailing
slash and query values are ignored (query parameter names still count,
except the affected parameter's own, since one tool records
`/product?id=1` and another `/product`), and the same parameter. Nothing is merged on this basis alone; a person
confirms every merge.
"""

import hashlib
import re

from dataclasses import dataclass
from typing import Optional
from urllib.parse import parse_qsl, urlsplit

from app.core.findings.normalize import normal_cwe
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

        if self.source.startswith('weakness:'):
            what = 'weakness'
        elif self.source.startswith('signature:'):
            what = 'signature'
        else:
            what = 'title'

        where = 'URL and parameter' if self.parameter else 'URL'

        return f'Same target, {what} and {where}'


def normal_title(title: str) -> str:
    return re.sub(r'\s+', ' ', title or '').strip().lower()


def normal_url(url: Optional[str], without: str = '') -> str:
    """
    A URL with what does not change the place it names removed: scheme
    and host case, a default port, a trailing slash, query values and
    the fragment. Parameter names are kept, sorted and unique, but for
    the one in `without` (compared without case).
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

    names = sorted({name for name, _ in parse_qsl(parts.query, keep_blank_values=True) if not without or name.lower() != without})
    query = '?' + '&'.join(names) if names else ''

    return f'{scheme}://{host}{path}{query}'


def duplicate_key(target_id: int, signature_id: Optional[int], title: str, url: Optional[str], parameter: Optional[str], cwe_id: Optional[str] = None) -> DuplicateKey:
    """
    The duplicate key of one finding.

    When a CWE is given, findings are keyed by that weakness class, so two
    findings of the same weakness at the same place group as candidates
    however they were produced (a signature and the agent for one bug under
    different titles). Without a CWE the key falls back to the signature,
    or to the normalised title when recorded by hand.
    """

    weakness = normal_cwe(cwe_id)

    if weakness:
        source = f'weakness:{weakness}'
    elif signature_id is not None:
        source = f'signature:{signature_id}'
    else:
        source = f'title:{normal_title(title)}'

    named = (parameter or '').strip().lower()

    return DuplicateKey(target_id=target_id, source=source, place=normal_url(url, without=named), parameter=named)
