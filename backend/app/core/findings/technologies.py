"""
Known vulnerabilities of a product version seen on a host
(`docs/guides/findings.md`, "Versions seen on a target"): which products
NVD can be asked about, and which of its records really name the version.

NVD's own version search answers loosely, so the ranges of every record
are read here. A record that names no version at all is left out.
"""

import re

from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Tuple


PRODUCTS: Dict[str, Tuple[str, ...]] = {
    'nginx':              ('f5:nginx', 'nginx:nginx'),
    'openresty':          ('openresty:openresty',),
    'apache-http-server': ('apache:http_server',),
    'litespeed':          ('litespeedtech:litespeed_web_server',),
    'caddy':              ('caddyserver:caddy',),
    'envoy':              ('envoyproxy:envoy',),
    'jetty':              ('eclipse:jetty',),
    'gunicorn':           ('gunicorn:gunicorn',),
    'werkzeug':           ('palletsprojects:werkzeug',),
    'tornado':            ('tornadoweb:tornado',),
    'python':             ('python:python',),
    'varnish':            ('varnish-software:varnish_cache', 'varnish_cache_project:varnish_cache'),
    'php':                ('php:php',),
    'next.js':            ('vercel:next.js',),
    'wordpress':          ('wordpress:wordpress',),
    'drupal':             ('drupal:drupal',),
    'joomla':             ('joomla:joomla\\!',),
    'jquery':             ('jquery:jquery',),
    'bootstrap':          ('getbootstrap:bootstrap',),
    'angular':            ('angular:angular',),
}
"""
Asset key of a technology to its NVD names (`vendor:product`).
"""

SHOWN = re.compile(r'^v?([0-9]+(?:\.[0-9]+)+)(.*)$')

EARLY = re.compile(r'(alpha|beta|rc|dev|canary|snapshot|pre|[ab])[._-]?([0-9]*)', re.I)

PRE_RANK = {'dev': 0, 'canary': 0, 'snapshot': 0, 'alpha': 1, 'a': 1, 'beta': 2, 'b': 2, 'pre': 3, 'rc': 4}
"""
How pre-release labels sort: a dev or snapshot build before alpha, then
beta, then a release candidate, all before the release itself.
"""

RELEASE_TAG = re.compile(r'(?i)(release|final|ga|v[0-9][0-9a-z._-]*)$')
"""
Trailing words that still name the release, not a build after it: a Spring
`.RELEASE`/`.Final`/`.GA`, or a date-stamped build such as Jetty's
`.v20210927`. These compare equal to the bare version.
"""

FIELD = re.compile(r'(?<!\\):')

RANK = ('none', 'low', 'medium', 'high', 'critical')


@dataclass(frozen=True)
class Known:
    """
    One CVE that names the version.

    Attributes:
        cve_id: Its id.
        severity: NVD's word, `none` when it gives none.
        score: Its CVSS base score, 0 when it gives none.
        summary: The English description, shortened.
        partly: It applies only together with another product or platform.
    """

    cve_id:   str
    severity: str
    score:    float
    summary:  str
    partly:   bool


def exact(version: Optional[str]) -> Optional[str]:
    """
    The numbers of a version complete enough to compare (`5.5.9` of
    `5.5.9-1ubuntu4`), or None for `3.13` or `10`.
    """

    match = SHOWN.match((version or '').strip())

    return match[1] if match and match[1].count('.') >= 2 else None


def order(version: str) -> Tuple[Any, ...]:
    """
    A key that sorts versions; a pre-release comes before its release.
    """

    version = version.split('+', 1)[0]
    match = re.match(r'[0-9]+(?:\.[0-9]+)*', version)
    numbers = [int(part) for part in match[0].split('.')] if match else []
    rest = version[match.end():] if match else version
    tail = rest.lstrip('.-_ ')
    early = EARLY.match(tail)

    while numbers and numbers[-1] == 0:
        numbers.pop()

    if early:
        suffix: Tuple[Any, ...] = (0, PRE_RANK.get(early[1].lower(), 2), int(early[2] or 0))
    elif not tail or RELEASE_TAG.match(tail):
        suffix = (1, 0, '')
    else:
        suffix = (1, 0, rest)

    return tuple(numbers), suffix


def names(match: Dict[str, Any], products: Tuple[str, ...], version: str) -> bool:
    """
    Whether one NVD match criterion names this version of the product.
    """

    parts = FIELD.split(str(match.get('criteria') or ''))

    if not match.get('vulnerable') or len(parts) < 13 or f'{parts[3]}:{parts[4]}' not in products or parts[10] not in ('*', '-', 'node.js'):
        return False

    if parts[5] != '*':
        return parts[6] in ('*', '-') and parts[5] != '-' and order(parts[5].replace('\\', '')) == order(version)

    here = order(version)
    bounds = {name: order(str(match[name])) for name in ('versionStartIncluding', 'versionStartExcluding', 'versionEndIncluding', 'versionEndExcluding') if match.get(name)}

    return bool(bounds) and all((
        'versionStartIncluding' not in bounds or here >= bounds['versionStartIncluding'],
        'versionStartExcluding' not in bounds or here > bounds['versionStartExcluding'],
        'versionEndIncluding' not in bounds or here <= bounds['versionEndIncluding'],
        'versionEndExcluding' not in bounds or here < bounds['versionEndExcluding'],
    ))


def rating(metrics: Dict[str, Any]) -> Tuple[str, float]:
    """
    Severity and score of the newest CVSS version NVD gives.
    """

    for key in ('cvssMetricV40', 'cvssMetricV31', 'cvssMetricV30', 'cvssMetricV2'):
        entries = metrics.get(key) or []

        if entries:
            entry = next((item for item in entries if item.get('type') == 'Primary'), entries[0])
            data = entry.get('cvssData') or {}
            severity = str(data.get('baseSeverity') or entry.get('baseSeverity') or 'none').lower()

            return severity if severity in RANK else 'none', float(data.get('baseScore') or 0)

    return 'none', 0.0


def known_in(records: List[Dict[str, Any]], products: Tuple[str, ...], version: str) -> List[Known]:
    """
    The CVEs among NVD's records that name this version, worst first.
    Rejected and disputed ones are left out.
    """

    found: Dict[str, Known] = {}

    for record in records:
        cve = record.get('cve') or {}

        if str(cve.get('vulnStatus')).lower() == 'rejected' or any('disputed' in (tag.get('tags') or []) for tag in cve.get('cveTags') or []):
            continue

        fits = [group for group in cve.get('configurations') or [] if any(names(match, products, version) for node in group.get('nodes') or [] if not node.get('negate') for match in node.get('cpeMatch') or [])]

        if not fits:
            continue

        severity, score = rating(cve.get('metrics') or {})
        text = next((item.get('value') for item in cve.get('descriptions') or [] if item.get('lang') == 'en'), '') or ''
        text = ' '.join(text.split())
        found[cve['id']] = Known(cve['id'], severity, score, text if len(text) <= 220 else f'{text[:219].rstrip()}…', all(str(group.get('operator')).upper() == 'AND' for group in fits))

    return sorted(found.values(), key=lambda item: (-item.score, item.cve_id))
