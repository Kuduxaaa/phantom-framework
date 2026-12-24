"""
Which names may be named to public services.
"""

from app.core.assets.hosts import is_ip


RESERVED = frozenset({
    'alt', 'arpa', 'corp', 'example', 'home', 'internal', 'intranet', 'invalid', 'lan', 'local', 'localdomain', 'localhost', 'onion', 'private', 'test',
})
"""
Suffixes that exist only inside a network or in documentation.
"""


def is_public_name(host: str) -> bool:
    """
    Whether a host is a name of the public DNS. Addresses and internal
    names have no public records, and asking a third party about an
    internal name would only disclose it.
    """

    return '.' in host and not is_ip(host) and host.rsplit('.', 1)[1] not in RESERVED
