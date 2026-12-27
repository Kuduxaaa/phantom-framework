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

import re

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


_HOST = re.escape(CANARY_HOST)

# A meta-refresh whose destination is the canary host: the value lands in
# the `url=` of an `http-equiv="refresh"` tag, which redirects with no
# click. Anchored on the sink, so the host merely echoed into page text —
# which is not a redirect — does not match.
_META_REFRESH = re.compile(
    r'<meta\b[^>]*?http-equiv\s*=\s*["\']?\s*refresh\b[^>]*?'
    r'content\s*=\s*["\'][^"\'>]*?url\s*=\s*[^"\'>]*?' + _HOST,
    re.IGNORECASE,
)

# A script that steers the browser to the canary host: an assignment to
# `location`/`location.href`, or `location.assign(`/`location.replace(`.
# Again anchored on the sink, not a bare mention of the host.
_JS_LOCATION = re.compile(
    r'\blocation\b\s*(?:\.\s*href\s*=|\.\s*(?:assign|replace)\s*\(|=)\s*'
    r'["\'][^"\']*?' + _HOST,
    re.IGNORECASE,
)


def body_target(response: Dict[str, Any]) -> bool:
    """
    Whether the response body redirects to the canary host without a
    redirect status: a meta refresh or a script that sets `location`. These
    are weaker evidence than a `Location` header — the browser must run the
    page — so a hit here is reported at lower confidence.

    The canary host is unique to this scan, so it only appears because the
    tested value reached the page; the patterns additionally require it to
    sit in a redirect sink, so a value merely echoed into the page, or put
    in an ordinary link the user would have to click, is not a finding.

    Args:
        response: The response to the canary value.

    Returns:
        True when the body drives a redirect to the canary host.
    """

    body = str(response.get('body') or '')

    if CANARY_HOST not in body:
        return False

    return bool(_META_REFRESH.search(body) or _JS_LOCATION.search(body))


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
