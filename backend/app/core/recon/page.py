"""
What a front page says about the software behind it and its headers.
"""

import html
import re

from typing import Dict, Iterable, List, Optional, Tuple
from urllib.parse import urlsplit

from app.core.assets.fingerprints import Technology, detect, merged
from app.core.assets.hosts import is_ip
from app.core.recon.checks import Check


READ = 400_000

TITLE = re.compile(r'<title[^>]*>(.*?)</title>', re.I | re.S)

GENERATOR = re.compile(r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']([A-Za-z][\w .+-]{1,40}?)(?:\s+v?([0-9][\w.-]*))?(?:[;,(][^"\']*)?["\']', re.I)

VERSION = r'([0-9]+(?:\.[0-9]+){1,3})'

MARKS: Tuple[Tuple[re.Pattern, str, float], ...] = (
    (re.compile(r'/wp-(?:content|includes)/'), 'WordPress', 0.9),
    (re.compile(r'id="__NEXT_DATA__"|/_next/static/'), 'Next.js', 0.9),
    (re.compile(r'/_nuxt/|window\.__NUXT__'), 'Nuxt', 0.9),
    (re.compile(rf'ng-version="{VERSION}'), 'Angular', 0.95),
    (re.compile(r'data-reactroot|react-dom(?:\.production)?(?:\.min)?\.js'), 'React', 0.7),
    (re.compile(r'\sdata-v-[0-9a-f]{8}[\s=>]'), 'Vue.js', 0.7),
    (re.compile(r'/_app/immutable/|data-sveltekit'), 'SvelteKit', 0.85),
    (re.compile(rf'jquery[.@/-]{VERSION}', re.I), 'jQuery', 0.85),
    (re.compile(rf'bootstrap[.@/-]{VERSION}', re.I), 'Bootstrap', 0.8),
    (re.compile(r'cdn\.shopify\.com/'), 'Shopify', 0.9),
    (re.compile(r'/sites/(?:default|all)/(?:files|themes|modules)/'), 'Drupal', 0.8),
    (re.compile(r'name="__VIEWSTATE"'), 'ASP.NET Web Forms', 0.95),
    (re.compile(r'name="csrfmiddlewaretoken"'), 'Django', 0.85),
    (re.compile(r'<app-root[\s>]'), 'Angular', 0.6),
)


def page_title(body: str) -> Optional[str]:
    match = TITLE.search(body[:READ])
    text = ' '.join(html.unescape(match[1]).split()) if match else ''

    return text[:200] or None


def page_technologies(headers: Iterable[Tuple[str, str]], body: str) -> List[Technology]:
    """
    Technologies from headers and markup; a version only when the page
    itself writes one.
    """

    body = body[:READ]
    found = detect(headers)
    generator = GENERATOR.search(body)

    if generator:
        found.append(Technology(generator[1].strip(), generator[2], 0.95, 'generator'))

    for pattern, name, confidence in MARKS:
        match = pattern.search(body)

        if match:
            found.append(Technology(name, match[1] if match.groups() else None, confidence, 'page'))

    return merged(found)


def header_checks(url: str, status: int, headers: Iterable[Tuple[str, str]], technologies: List[Technology]) -> List[Check]:
    """
    The protections a page's answer misses. A redirect or an error page
    says little about the application, so only its transport is judged.
    """

    values: Dict[str, str] = {}

    for name, value in headers:
        key = name.lower()
        values[key] = f'{values[key]}, {value}' if key in values else value

    checks: List[Check] = []

    if url.startswith('https://') and not is_ip((urlsplit(url).hostname or '')) and 'strict-transport-security' not in values:
        checks.append(Check(f'web.hsts:{url}', 'No Strict-Transport-Security', 'warn', 'A first visit over plain HTTP can be intercepted.', 'low', 'CWE-319',
                            'Send Strict-Transport-Security: max-age=31536000; includeSubDomains once every subdomain works over HTTPS.', url))

    if 200 <= status < 300 and 'html' in values.get('content-type', ''):
        policy = values.get('content-security-policy', '').lower()

        if not policy:
            checks.append(Check(f'web.csp:{url}', 'No Content-Security-Policy', 'info', 'Nothing limits what an injected script could load or run.', url=url))

        if 'frame-ancestors' not in policy and 'x-frame-options' not in values:
            checks.append(Check(f'web.framing:{url}', 'The page can be framed by any site', 'warn', 'Neither frame-ancestors nor X-Frame-Options is sent. It matters where a click changes something.', 'low', 'CWE-1021',
                                "Send Content-Security-Policy: frame-ancestors 'self'.", url))

        if values.get('x-content-type-options', '').lower() != 'nosniff':
            checks.append(Check(f'web.nosniff:{url}', 'No X-Content-Type-Options', 'info', 'Browsers may guess a file type other than the one sent.', url=url))

    shown = [f'{item.name} {item.version}' for item in technologies if item.version and item.evidence in ('server', 'x-powered-by', 'generator')]

    if shown:
        checks.append(Check(f'web.versions:{url}', 'Exact versions are shown', 'info', ', '.join(shown), url=url))

    return checks
