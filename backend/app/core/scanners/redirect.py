"""
Open-redirect analysis: the scanner's own check that a parameter decides
where a redirect sends the browser, needing no signature.

A parameter is given a canary address on an unrelated host. When the
application answers with a redirect whose `Location` points at that host,
the parameter is steering the redirect to a site the application never
chose: an open redirect, which phishing and token-leak attacks abuse. The
reading rests on the `Location` header the application itself returns, and
only when it resolves to the canary host, so a parameter that is merely
echoed into the page, or a redirect the application keeps on its own host,
is not mistaken for a hole.
"""

from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import quote, urljoin, urlsplit

from app.core.scanners.reflection import probe_points


CANARY_HOST = 'phantom-open-redirect.example'

SENTINEL = 'PHANTOMREDIR'

REDIRECT_STATUSES = frozenset({301, 302, 303, 307, 308})

PAYLOADS: Tuple[Tuple[str, str], ...] = (
    ('absolute', f'https://{CANARY_HOST}/'),
    ('scheme-relative', f'//{CANARY_HOST}/'),
    ('backslash', f'/\\{CANARY_HOST}/'),
)


def _fill(point: Dict[str, Any], payload: str) -> Dict[str, Any]:
    encoded = quote(payload, safe='')

    return {
        'url':  point['url'].replace(SENTINEL, encoded),
        'body': point['body'].replace(SENTINEL, encoded) if point.get('body') is not None else None,
    }


def plan(endpoints: Any, forms: Any, base_url: str, limit: int) -> List[Dict[str, Any]]:
    """
    One test per parameter the crawl found, each carrying the canary address
    in that parameter under every payload variant.

    Args:
        endpoints: Injection paths like `/go?next={{payload}}`.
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
        requests = {label: _fill(point, payload) for label, payload in PAYLOADS}

        out.append({
            'method':       point['method'],
            'parameter':    point['parameter'],
            'affected_url': point['url'].replace(SENTINEL, '').split('?', 1)[0],
            'requests':     requests,
        })

    return out


def _location(headers: Dict[str, Any]) -> Optional[str]:
    for name, value in (headers or {}).items():
        if str(name).lower() == 'location':
            return str(value)

    return None


def verdict(base_url: str, response: Dict[str, Any]) -> bool:
    """
    Whether a response redirects to the canary host, which means the tested
    parameter controls the redirect target.

    Args:
        base_url: The request's own address, to resolve a relative location.
        response: The response to the canary value.

    Returns:
        True when the status is a redirect and its resolved location lands on
        the canary host.
    """

    if response.get('status_code') not in REDIRECT_STATUSES:
        return False

    location = _location(response.get('headers', {}))

    if not location:
        return False

    resolved = urljoin(response.get('url') or base_url, location.replace('\\', '/'))

    return (urlsplit(resolved).hostname or '').lower() == CANARY_HOST
