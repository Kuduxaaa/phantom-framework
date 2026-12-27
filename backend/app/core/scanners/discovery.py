"""
What the crawler reads beyond HTML links: paths named in an
application's JavaScript (API calls and client routes of single-page
applications) and the GET operations of an OpenAPI or Swagger document.
Pure functions; nothing here sends a request.
"""

import json
import re

from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse


QUOTED = re.compile(r"""(["'`])((?:https?://[A-Za-z0-9.\-:]+)?/[A-Za-z0-9_\-./~%]*(?:\?[A-Za-z0-9_\-.~%=&]*)?)\1""")

ADDRESS = r"""((?:https?://[A-Za-z0-9.\-:]+)?/[A-Za-z0-9_\-./~%]*[A-Za-z0-9_\-~%])"""

BASES = (
    re.compile(r"""\b(?:fetch|axios(?:\.[a-z]+)?|request|ajax)\(\s*["']""" + ADDRESS + r"""["']\s*\+"""),
    re.compile(r"""\b(?:fetch|axios(?:\.[a-z]+)?|request|ajax)\(\s*`""" + ADDRESS + r"""\$\{"""),
    re.compile(r"""\.open\(\s*[^,()]{1,40},\s*["']""" + ADDRESS + r"""["']\s*\+"""),
    re.compile(r"""\b(?:base_?(?:url|path)|api_?(?:url|base|root|prefix|path)|(?:url|api)_?prefix)["']?\s*[:=]\s*["'`]""" + ADDRESS + r"""/?["'`]""", re.IGNORECASE),
)
"""
Where a script names the address its API calls start with: the literal a
request function joins its argument to, or a setting such as `baseURL`.
"""

MAX_BASES = 3

API_DOCUMENTS = ('/openapi.json', '/swagger.json', '/v3/api-docs')

ROBOTS = '/robots.txt'

SITEMAPS = ('/sitemap.xml',)

MAX_DIRECTORY_PATHS = 200

LOC = re.compile(r'<loc>\s*([^<\s]{1,2048})\s*</loc>', re.I)

MAX_SCRIPT_PATHS = 200

MAX_API_PATHS = 500

ASSET_SUFFIXES = ('.png', '.jpg', '.jpeg', '.gif', '.svg', '.ico', '.webp', '.css', '.woff', '.woff2', '.ttf', '.map', '.mp4', '.mp3')


def script_bases(body: str, origin: str) -> List[str]:
    """
    The same-origin paths a script puts in front of the ones it calls:
    `/api` of `fetch('/api' + path)` or of `baseURL: '/api'`.
    """

    found: List[str] = []

    for pattern in BASES:
        for match in pattern.finditer(body or ''):
            value = match.group(1)

            if value.startswith('http'):
                parsed = urlparse(value)

                if f'{parsed.scheme}://{parsed.netloc}' != origin:
                    continue

                value = parsed.path

            if len(value) > 1 and '//' not in value and value not in found:
                found.append(value)

    return found[:MAX_BASES]


def script_paths(body: str, origin: str) -> List[str]:
    """
    Same-origin paths written as string literals in a script: `/api/x`,
    `"/route"`, or a full URL on `origin` (`scheme://host[:port]`). When the
    script joins its calls to a base, each path is given under it too,
    since a literal may be a call or a client route. Templated strings,
    protocol-relative URLs, other hosts and static assets are left out.
    """

    bases = script_bases(body, origin)
    found: List[str] = []
    seen = set()

    for match in QUOTED.finditer(body or ''):
        value = match.group(2)

        if value.startswith('//') or '//' in urlparse(value).path:
            continue

        if value.startswith('http'):
            parsed = urlparse(value)

            if f'{parsed.scheme}://{parsed.netloc}' != origin:
                continue

            value = parsed.path + (f'?{parsed.query}' if parsed.query else '')

        if len(value) < 2 or value.lower().split('?')[0].endswith(ASSET_SUFFIXES) or value in seen:
            continue

        under = [] if any(value == base or value.startswith(f'{base}/') for base in bases) else [f'{base}{value}' for base in bases]

        for path in (value, *under):
            if path not in seen:
                seen.add(path)
                found.append(path)

        if len(found) >= MAX_SCRIPT_PATHS:
            break

    return found[:MAX_SCRIPT_PATHS]


def api_document(body: str) -> Optional[Dict[str, Any]]:
    """
    The parsed document when `body` is an OpenAPI 3 or Swagger 2 JSON
    document with paths, else None.
    """

    try:
        data = json.loads(body)
    except (TypeError, ValueError):
        return None

    if isinstance(data, dict) and isinstance(data.get('paths'), dict) and ('openapi' in data or 'swagger' in data):
        return data

    return None


def get_operations(document: Dict[str, Any]) -> List[Tuple[str, List[str]]]:
    """
    Each GET path without path templates and the names of its query
    parameters (from the operation and the path item). Other methods are
    never listed: the crawler only reads.
    """

    found: List[Tuple[str, List[str]]] = []
    base = ''

    servers = document.get('servers') or []

    if servers and isinstance(servers[0], dict):
        base = urlparse(str(servers[0].get('url') or '')).path.rstrip('/')
    elif isinstance(document.get('basePath'), str):
        base = document['basePath'].rstrip('/')

    for path, item in list((document.get('paths') or {}).items())[:MAX_API_PATHS]:
        if not isinstance(item, dict) or '{' in path or not isinstance(item.get('get'), dict):
            continue

        names: List[str] = []

        for parameter in [*(item.get('parameters') or []), *(item['get'].get('parameters') or [])]:
            if isinstance(parameter, dict) and parameter.get('in') == 'query' and isinstance(parameter.get('name'), str) and parameter['name'] not in names:
                names.append(parameter['name'])

        found.append((f'{base}{path}', names))

    return found


def robots_targets(body: str) -> Tuple[List[str], List[str]]:
    """
    What a `robots.txt` names: the paths of its `Allow`/`Disallow` rules and
    the sitemaps it points to. A directive is a hint to a crawler about where
    a site keeps pages, so a disallowed path is often exactly the interesting
    one. Wildcards (`*`, `$`) are cut back to the fixed prefix, and only
    rooted paths with a letter in them are kept.

    Returns:
        `(paths, sitemaps)`: same-origin paths to crawl, and sitemap URLs to
        read (which may be on another host).
    """

    paths: List[str] = []
    sitemaps: List[str] = []

    for line in (body or '').splitlines()[:5000]:
        line = line.strip()

        if not line or line.startswith('#'):
            continue

        key, sep, value = line.partition(':')

        if not sep:
            continue

        key = key.strip().lower()
        value = value.split('#', 1)[0].strip()

        if key in ('allow', 'disallow'):
            path = value.split('*', 1)[0].split('$', 1)[0].strip()

            if path.startswith('/') and len(path) > 1 and re.search(r'[A-Za-z]', path) and path not in paths:
                paths.append(path)

        elif key == 'sitemap' and value and value not in sitemaps:
            sitemaps.append(value)

    return paths[:MAX_DIRECTORY_PATHS], sitemaps[:MAX_DIRECTORY_PATHS]


def sitemap_locs(body: str) -> List[str]:
    """
    The URLs a `sitemap.xml` lists, from its `<loc>` elements. A sitemap
    index lists other sitemaps the same way, so a `<loc>` that is itself a
    sitemap is read next. Returns an empty list when the body is not a
    sitemap (a site that serves its app shell for an unknown path).
    """

    text = body or ''

    if '<loc' not in text.lower() or ('<urlset' not in text.lower() and '<sitemapindex' not in text.lower()):
        return []

    seen: List[str] = []

    for match in LOC.finditer(text):
        value = match.group(1).strip()

        if value and value not in seen:
            seen.append(value)

        if len(seen) >= MAX_DIRECTORY_PATHS:
            break

    return seen
