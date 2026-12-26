"""
OS command-injection analysis: the scanner's own inference that a parameter
reaches a shell command, needing no signature.

A parameter is given a value that, after a command separator, asks the shell
to `echo` a unique marker. The marker is written with a shell construct that
collapses to nothing only when a shell evaluates it (`PH4NT$()0M` becomes
`PH4NT0M`), so the marker appears whole in the answer only if the value was
run by a shell, never from the application merely reflecting the value back
(a reflection would carry the `$()` that a shell removes). Nothing destructive
is run: the payload only asks the shell to repeat a marker, so a hit proves
the parameter reaches a command, not that anything was damaged.
"""

import secrets

from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import quote

from app.core.scanners.reflection import probe_points


SENTINEL = 'PHANTOMCMDI'


def token() -> Tuple[str, str]:
    """
    A unique marker and the spelling that only a shell collapses to it.

    Returns:
        `(marker, spelled)`: `marker` is what appears in the answer when a
        shell ran the value; `spelled` carries an empty command substitution
        inside the marker, which a shell removes and a bare reflection keeps.
    """

    marker = 'ph' + secrets.token_hex(5) + 'cmd'
    cut = len(marker) // 2

    return marker, f'{marker[:cut]}$(){marker[cut:]}'


def payloads(spelled: str) -> List[str]:
    """
    Values that, after a separator, ask the shell to echo the marker. Each
    separator ends the application's own command so the echo runs on its own.
    """

    return [
        f'; echo {spelled}',
        f'| echo {spelled}',
        f'& echo {spelled}',
        f'\n echo {spelled}\n',
        f'"; echo {spelled}; "',
        f"'; echo {spelled}; '",
    ]


def _fill(point: Dict[str, Any], value: str) -> Dict[str, Any]:
    encoded = quote(value, safe='')

    return {
        'url':  point['url'].replace(SENTINEL, encoded),
        'body': point['body'].replace(SENTINEL, encoded) if point.get('body') is not None else None,
    }


def plan(endpoints: Any, forms: Any, base_url: str, limit: int, spelled: str, form_defaults: Any = None) -> List[Dict[str, Any]]:
    """
    One test per parameter the crawl found: a request for each payload that
    asks the shell to echo the marker.

    Args:
        endpoints: Injection paths like `/ping?host={{payload}}`.
        forms: Form inventory entries `{method, path, inputs}`.
        base_url: Address the scan starts from, for host and scheme.
        limit: Most parameters to test.
        spelled: The marker spelled with an empty command substitution.
        form_defaults: `(method, path)` to a form's fixed control values.

    Returns:
        `{method, parameter, affected_url, requests}`, requests a list of
        `{url, body}`, one per payload.
    """

    points = probe_points(endpoints, forms, base_url, SENTINEL, form_defaults)[:limit]
    out: List[Dict[str, Any]] = []

    for point in points:
        out.append({
            'method':       point['method'],
            'parameter':    point['parameter'],
            'affected_url': point['url'].replace(SENTINEL, '').split('?', 1)[0],
            'requests':     [_fill(point, payload) for payload in payloads(spelled)],
        })

    return out


def verdict(response: Dict[str, Any], marker: str) -> Optional[str]:
    """
    Whether the answer carries the collapsed marker, which means a shell ran
    the value. The marker is returned as evidence, else None.
    """

    if response.get('status_code') in (0, None):
        return None

    return marker if marker in str(response.get('body') or '') else None
