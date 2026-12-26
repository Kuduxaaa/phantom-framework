"""
Server-side request-forgery (SSRF) analysis: the scanner's own inference
that a parameter makes the server fetch an address, needing no signature.

Two readings, both benign:

- Out-of-band. A parameter whose name or seen value looks like an address is
  given a unique callback URL minted on the scan's own out-of-band server. If
  that server is called, the target fetched the address the parameter named,
  which is server-side request forgery. Nothing is read from the target; the
  proof is only that a request reached a URL that exists just for this check.
- Cloud metadata. The parameter is pointed at the cloud metadata address
  (`169.254.169.254`, `metadata.google.internal`). An answer that carries a
  metadata listing the baseline did not means the server fetched it, which is
  the high-impact form of SSRF.

Only addresses are sent; no payload acts on the host.
"""

import re

from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import quote, urlsplit

from app.core.scanners.reflection import probe_points


SENTINEL = 'PHANTOMSSRF'

HINTS = (
    'url', 'uri', 'link', 'src', 'source', 'dest', 'destination', 'redirect',
    'next', 'callback', 'cb', 'webhook', 'feed', 'rss', 'proxy', 'fetch',
    'load', 'remote', 'site', 'domain', 'host', 'target', 'image', 'img',
    'avatar', 'preview', 'thumbnail', 'return', 'goto', 'forward', 'continue',
    'import', 'document', 'download', 'endpoint', 'server', 'path',
)

METADATA = (
    'http://169.254.169.254/latest/meta-data/',
    'http://169.254.169.254/latest/user-data',
    'http://metadata.google.internal/computeMetadata/v1/',
)

# Tokens that show in a metadata answer's body but never in the addresses
# above, so a page that only reflects the address back is not mistaken for a
# server that fetched the metadata service.
MARKERS = ('ami-id', 'ami-launch-index', 'instance-id', 'instance-action', 'instance-type', 'reservation-id', 'block-device-mapping', 'security-groups', 'local-hostname', 'local-ipv4')


def wants_url(name: str, value: Optional[str]) -> bool:
    """
    Whether a parameter looks like it carries an address: its name hints at
    one, or the value the crawl saw was an address.
    """

    low = (name or '').lower()

    if any(hint == low or hint in low for hint in HINTS):
        return True

    return bool(value and re.match(r'https?://', str(value)))


def fill(point: Dict[str, Any], value: str) -> Dict[str, Any]:
    encoded = quote(value, safe='')

    return {
        'url':  point['url'].replace(SENTINEL, encoded),
        'body': point['body'].replace(SENTINEL, encoded) if point.get('body') is not None else None,
    }


def candidates(endpoints: Any, forms: Any, base_url: str, limit: int, values: Dict[Tuple[str, str, str], str], form_defaults: Any = None) -> List[Dict[str, Any]]:
    """
    The parameters worth an SSRF test: those that look like they carry an
    address. Each is `{method, parameter, affected_url, point}`, the point
    ready for `fill` with a metadata address or a callback URL.
    """

    points = probe_points(endpoints, forms, base_url, SENTINEL, form_defaults)
    out: List[Dict[str, Any]] = []

    for point in points:
        value = values.get((point['method'], urlsplit(point['url']).path, point['parameter']))

        if not wants_url(point['parameter'], value):
            continue

        out.append({
            'method':       point['method'],
            'parameter':    point['parameter'],
            'affected_url': point['url'].replace(SENTINEL, '').split('?', 1)[0],
            'point':        point,
        })

        if len(out) >= limit:
            break

    return out


def metadata_verdict(baseline: Dict[str, Any], response: Dict[str, Any]) -> Optional[str]:
    """
    Whether the answer carries a cloud-metadata listing the baseline did not,
    which means the server fetched the metadata address. Returns the marker
    it found, else None.
    """

    if response.get('status_code') in (0, None):
        return None

    body = str(response.get('body') or '').lower()
    base = str(baseline.get('body') or '').lower()

    return next((marker for marker in MARKERS if marker in body and marker not in base), None)
