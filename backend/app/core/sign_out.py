"""
Addresses whose usual English name says they end a session.

A first, free check. A scan does not depend on it: `engines/session_watch.py`
tells from the site's behaviour which address ended a session, whatever it
is called.
"""

import re

from urllib.parse import urlsplit


SIGN_OUT = re.compile(r'(^|[/_.\-?&=])(log[-_]?(out|off)|sign[-_]?(out|off)|end[-_]?session|revoke)($|[/_.\-?&=])', re.I)


def signs_out(url: str) -> bool:
    """
    Whether the path or the query of an address says it ends a session.
    """

    parts = urlsplit(url)

    return bool(SIGN_OUT.search(parts.path) or (parts.query and SIGN_OUT.search(f'?{parts.query}')))
