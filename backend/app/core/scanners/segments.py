"""
Which parts of an address name a record and not a route.
"""

import re


UUID = re.compile(r'[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}')


def looks_like_id(segment: str) -> bool:
    """
    Whether a path segment looks like a record identifier a REST route
    puts into a query, rather than a fixed route word or a file.

    A number, a UUID, a long hex string (a hash or id) or a token that
    mixes letters and digits (`ab12`, `order-2024`) is treated as an id.
    A plain word (`about`, `users`, `v1`) or anything with a dot (a file)
    is left alone, so the scan does not probe every static route.
    """

    if not segment or '.' in segment:
        return False

    if segment.isdigit():
        return True

    low = segment.lower()

    if UUID.fullmatch(low):
        return True

    if len(low) >= 8 and all(character in '0123456789abcdef' for character in low):
        return True

    return len(segment) >= 4 and any(character.isdigit() for character in segment) and any(character.isalpha() for character in segment)
