"""
What one send changed compared with the one before it, by name only: a
changed header or body field is named and its value is never repeated.
"""

import json

from typing import Any, Dict, List, Tuple
from urllib.parse import parse_qsl, urlsplit


MAX_CHANGES = 12


def _split(raw: str) -> Tuple[str, str, Dict[str, List[str]], str]:
    """
    Method, target, headers by lower-case name (the first spelling is kept
    as the first value) and body of a raw request.
    """

    text = raw.replace('\r\n', '\n')
    head, _, body = text.partition('\n\n')
    first, *lines = head.split('\n')
    method, _, rest = first.strip().partition(' ')
    headers: Dict[str, List[str]] = {}

    for line in lines:
        name, colon, value = line.partition(':')

        if colon and name.strip():
            headers.setdefault(name.strip().lower(), [name.strip()]).append(value.strip())

    return method, rest.split(' ')[0], headers, body


def _named(before: Dict[str, Any], after: Dict[str, Any], prefix: str = '') -> List[str]:
    """
    Keys added (`+`), removed (`-`) or given another value.
    """

    changed = [f'{prefix}{key}' for key in after if key in before and before[key] != after[key]]
    added = [f'+{prefix}{key}' for key in after if key not in before]
    removed = [f'-{prefix}{key}' for key in before if key not in after]

    return changed + added + removed


def _query(target: str) -> Dict[str, List[str]]:
    """
    Query parameters by name.
    """

    values: Dict[str, List[str]] = {}

    for name, value in parse_qsl(urlsplit(target).query, keep_blank_values=True):
        values.setdefault(name, []).append(value)

    return values


def _body(before: str, after: str) -> List[str]:
    """
    Changed top-level JSON fields, or just `body`.
    """

    if before == after:
        return []

    try:
        old, new = json.loads(before), json.loads(after)

    except ValueError:
        return ['body']

    if not isinstance(old, dict) or not isinstance(new, dict):
        return ['body']

    return _named(old, new, 'body.') or ['body']


def changes(before: str, after: str) -> List[str]:
    """
    What changed between two raw requests.

    Args:
        before: The earlier request.
        after: The later one.

    Returns:
        Names such as `method`, `path`, `?id`, `Cookie`, `+X-Role` or
        `body.price`; empty when they are the same request.
    """

    old_method, old_target, old_headers, old_body = _split(before)
    new_method, new_target, new_headers, new_body = _split(after)
    found: List[str] = []

    if old_method != new_method:
        found.append('method')

    if old_target.split('?')[0] != new_target.split('?')[0]:
        found.append('path')

    found += _named(_query(old_target), _query(new_target), '?')

    spelled = {**{key: value[0] for key, value in old_headers.items()}, **{key: value[0] for key, value in new_headers.items()}}
    length = 'content-length'

    found += _named(
        {spelled[key]: value[1:] for key, value in old_headers.items() if key != length},
        {spelled[key]: value[1:] for key, value in new_headers.items() if key != length},
    )

    return (found + _body(old_body, new_body))[:MAX_CHANGES]
