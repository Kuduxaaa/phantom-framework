"""
Addresses that end or ask for a session.

A tool working in somebody's session must not open a sign-out address:
everything after it would be tested signed out.
"""

import re

from urllib.parse import urlsplit


SIGN_OUT = re.compile(r'(^|[/_.\-?&=])(log[-_]?(out|off)|sign[-_]?(out|off)|end[-_]?session|revoke)($|[/_.\-?&=])', re.I)

SIGN_IN = re.compile(r'(^|[/_.\-])(log[-_]?(in|on)|sign[-_]?(in|on)|sso|auth|authenticate|account/login)($|[/_.\-])', re.I)


def signs_out(url: str) -> bool:
    """
    Whether the path or the query of an address says it ends a session.
    """

    parts = urlsplit(url)

    return bool(SIGN_OUT.search(parts.path) or (parts.query and SIGN_OUT.search(f'?{parts.query}')))


def signs_in(path: str) -> bool:
    """
    Whether a path looks like a sign-in page.
    """

    return bool(SIGN_IN.search(path))
