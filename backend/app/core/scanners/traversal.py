"""
Path-traversal analysis: the scanner's own check that a parameter reaches
the file system, needing no signature.

A parameter is given a value that climbs out of the directory the
application meant to serve from and names a file every host has. When the
answer carries that file's unmistakable content, the parameter is reading
an arbitrary path: local file disclosure, and often the road to worse. The
reading rests on the file's own signature in the response (the shape of
`/etc/passwd`, of a Windows `.ini`), so an error page or a mere echo of the
value is not mistaken for a hole.
"""

import re

from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import quote

from app.core.scanners.reflection import probe_points


SENTINEL = 'PHANTOMTRAVERSAL'

PAYLOADS: Tuple[Tuple[str, str], ...] = (
    ('unix', '../../../../../../../../etc/passwd'),
    ('unix-encoded', '..%2f..%2f..%2f..%2f..%2f..%2f..%2f..%2fetc%2fpasswd'),
    ('unix-double', '..%252f..%252f..%252f..%252f..%252f..%252f..%252f..%252fetc%252fpasswd'),
    ('unix-nested', '....//....//....//....//....//....//etc/passwd'),
    ('unix-absolute', '%2fetc%2fpasswd'),
    ('unix-null', '..%2f..%2f..%2f..%2f..%2f..%2f..%2f..%2fetc%2fpasswd%00'),
    ('windows', '..\\..\\..\\..\\..\\..\\..\\..\\windows\\win.ini'),
    ('windows-absolute', 'C:%5cwindows%5cwin.ini'),
)

SIGNS: Tuple[Tuple[re.Pattern, str], ...] = (
    (re.compile(r'root:.*?:0:0:', re.MULTILINE), 'unix'),
    (re.compile(r'(?im)^\s*\[(extensions|fonts|mci extensions)\]\s*$'), 'windows'),
    (re.compile(r'(?i)for 16-bit app support'), 'windows'),
    (re.compile(r'(?im)^\s*\[boot loader\]\s*$'), 'windows'),
)


def _fill(point: Dict[str, Any], payload: str) -> Dict[str, Any]:
    encoded = payload if '%' in payload else quote(payload, safe='')

    return {
        'url':  point['url'].replace(SENTINEL, encoded),
        'body': point['body'].replace(SENTINEL, encoded) if point.get('body') is not None else None,
    }


def plan(endpoints: Any, forms: Any, base_url: str, limit: int) -> List[Dict[str, Any]]:
    """
    One test per parameter the crawl found, each carrying a traversal value
    under every payload variant.

    Args:
        endpoints: Injection paths like `/download?file={{payload}}`.
        forms: Form inventory entries `{method, path, inputs}`.
        base_url: Address the scan starts from, for host and scheme.
        limit: Most parameters to test.

    Returns:
        `{method, parameter, affected_url, requests}`, where requests is
        `{label: {url, body}}`, one per payload variant.
    """

    points = probe_points(endpoints, forms, base_url, SENTINEL)[:limit]
    out: List[Dict[str, Any]] = []

    for point in points:
        requests = {'base': _fill(point, 'phantom')}
        requests.update({label: _fill(point, payload) for label, payload in PAYLOADS})

        out.append({
            'method':       point['method'],
            'parameter':    point['parameter'],
            'affected_url': point['url'].replace(SENTINEL, '').split('?', 1)[0],
            'requests':     requests,
        })

    return out


def verdict(baseline: Dict[str, Any], response: Dict[str, Any]) -> Optional[str]:
    """
    Whether a response discloses a system file the baseline did not, which
    means the parameter reads an arbitrary path.

    Args:
        baseline: The response to the parameter's normal value.
        response: The response to a traversal value.

    Returns:
        `'unix'` or `'windows'` when a file signature shows in the answer and
        not already in the baseline, else None.
    """

    if response.get('status_code') in (0, None):
        return None

    body = str(response.get('body') or '')
    base_body = str(baseline.get('body') or '')

    for pattern, platform in SIGNS:
        if pattern.search(body) and not pattern.search(base_body):
            return platform

    return None
