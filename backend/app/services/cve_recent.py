"""
Newly published CVEs (`docs/guides/findings.md`, "What is new"): read
from NVD with the rest of the CVE library, kept in its file, and compared
with the technologies in the inventory on this machine.

NVD is asked only for the dates. Without a key it answers five questions
in thirty seconds, so the pages are asked for one at a time, six seconds
apart; a month takes a minute or two.

NVD adds its own product names to a new CVE late or never, so the product
its publisher names is compared as well, by its whole name: a plugin of a
product is not the product.
"""

import asyncio
import re
import sqlite3
import time

from datetime import datetime, timedelta, timezone
from typing import Any, Awaitable, Callable, Dict, List, Optional, Tuple

import httpx

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.assets.types import AssetType, ReviewState
from app.core.findings.cve import normal_cve
from app.core.findings.technologies import FIELD, PRODUCTS, rating
from app.models.research_asset import ResearchAsset
from app.services.version_check import NVD


DAYS = 30

PAGE = 2_000

MAX_PAGES = 40

APART = 6.0

TRIES = 2

SUMMARY = 220

STAMP = '%Y-%m-%dT%H:%M:%S'

CVSS = {'cvssMetricV40': '4.0', 'cvssMetricV31': '3.1', 'cvssMetricV30': '3.0', 'cvssMetricV2': '2.0'}

FIELDS = ('cve_id', 'published', 'severity', 'score', 'cvss_version', 'summary')

TABLES = (
    'CREATE TABLE recent (cve_id TEXT PRIMARY KEY, published TEXT, severity TEXT, score REAL, cvss_version TEXT, summary TEXT)',
    'CREATE TABLE recent_products (cve_id TEXT, product TEXT, PRIMARY KEY (cve_id, product)) WITHOUT ROWID',
)

PUBLISHED_AS: Dict[str, Tuple[str, ...]] = {
    'nginx':     ('nginxopensource',),
    'python':    ('cpython',),
    'drupal':    ('drupalcore',),
    'joomla':    ('joomlacms',),
    'jetty':     ('eclipsejetty', 'jettyproject'),
    'varnish':   ('varnishcache',),
    'litespeed': ('litespeedwebserver',),
}
"""
Other whole names publishers give a technology, by its asset key.
"""

Query = Callable[..., List[tuple]]


def plain(name: str) -> str:
    """
    A product name without case, punctuation or the owner before a slash
    (`vercel/next.js` is `nextjs`).
    """

    return re.sub(r'[^a-z0-9]', '', name.lower().rsplit('/', 1)[-1])


async def wait(seconds: float) -> None:
    """
    Hold the next question to NVD.
    """

    await asyncio.sleep(max(seconds, 0))


def products_of(cve: Dict[str, Any]) -> List[str]:
    """
    The products a CVE affects: the plain names its publisher gives and
    the `vendor:product` names NVD files it under.
    """

    found = set()

    for source in cve.get('affected') or []:
        for item in source.get('affectedData') or []:
            versions = item.get('versions') or []

            if item.get('defaultStatus') == 'affected' or any(version.get('status') == 'affected' for version in versions):
                name = plain(str(item.get('product') or ''))

                if len(name) > 2 and name != 'na':
                    found.add(name)

    for group in cve.get('configurations') or []:
        for node in group.get('nodes') or []:
            for match in node.get('cpeMatch') or []:
                parts = FIELD.split(str(match.get('criteria') or ''))

                if match.get('vulnerable') and not node.get('negate') and len(parts) >= 13 and parts[10] in ('*', '-', 'node.js'):
                    found.add(f'{parts[3]}:{parts[4]}')

    return sorted(found)


def read_page(body: Dict[str, Any]) -> Tuple[List[tuple], List[tuple]]:
    """
    Rows of one NVD page, and the products of each CVE. Rejected CVEs are
    left out.
    """

    rows: List[tuple] = []
    products: List[tuple] = []

    for record in body['vulnerabilities']:
        cve = record['cve']
        name = normal_cve(cve.get('id'))

        if name is None or not cve.get('published') or str(cve.get('vulnStatus')).lower() == 'rejected':
            continue

        metrics = cve.get('metrics') or {}
        severity, score = rating(metrics)
        text = next((item.get('value') for item in cve.get('descriptions') or [] if item.get('lang') == 'en'), '') or ''
        text = ' '.join(text.split())
        rows.append((name, str(cve['published'])[:19], severity if severity != 'none' else None, score or None, CVSS.get(next((key for key in CVSS if metrics.get(key)), '')) if score else None, text if len(text) <= SUMMARY else f'{text[:SUMMARY - 1].rstrip()}…'))
        products += [(name, product) for product in products_of(cve)]

    return rows, products


async def read_recent(read: Callable[[str], Awaitable[bytes]], parse: Callable[[bytes], Dict[str, Any]]) -> Dict[str, Any]:
    """
    Every CVE published in the last 30 days.

    Args:
        read: Downloads an address.
        parse: Turns a downloaded page into JSON.

    Raises:
        httpx.HTTPError, ValueError, KeyError, TypeError: NVD could not
            answer in full.
    """

    now = datetime.now(timezone.utc).replace(microsecond=0, tzinfo=None)
    start = now - timedelta(days=DAYS)
    rows: List[tuple] = []
    products: List[tuple] = []
    seen = 0
    asked: Optional[float] = None

    for _page in range(MAX_PAGES):
        url = str(httpx.URL(NVD, params={'pubStartDate': f'{start.strftime(STAMP)}.000Z', 'pubEndDate': f'{now.strftime(STAMP)}.000Z', 'resultsPerPage': PAGE, 'startIndex': seen}))

        for left in reversed(range(TRIES)):
            if asked is not None:
                await wait(asked + APART - time.monotonic())

            asked = time.monotonic()

            try:
                data = await read(url)

                break

            except httpx.HTTPError as error:
                refused = isinstance(error, httpx.HTTPStatusError) and error.response.status_code < 500

                if refused or not left:
                    raise

        body = await asyncio.to_thread(parse, data)
        found, named = await asyncio.to_thread(read_page, body)
        rows += found
        products += named
        seen += len(body['vulnerabilities'])

        if seen >= int(body['totalResults']):
            break

        if not body['vulnerabilities']:
            raise ValueError('NVD stopped before the end')
    else:
        raise ValueError('NVD has too many records')

    if not rows:
        raise ValueError('NVD named no new CVE')

    return {'rows': rows, 'products': products, 'at': now.replace(tzinfo=timezone.utc).isoformat()}


def store_recent(store: sqlite3.Connection, recent: Dict[str, Any]) -> None:
    """
    Write the new CVEs into a library being built.
    """

    for table in TABLES:
        store.execute(table)

    store.executemany('INSERT OR REPLACE INTO recent VALUES (?, ?, ?, ?, ?, ?)', recent['rows'])
    store.executemany('INSERT OR REPLACE INTO recent_products VALUES (?, ?)', recent['products'])


async def technologies(session: AsyncSession) -> Dict[str, List[str]]:
    """
    The product names of the technologies in the inventory, each with how
    the inventory calls it. Ignored assets are left out.
    """

    rows = await session.execute(
        select(ResearchAsset.key, ResearchAsset.value)
        .where(ResearchAsset.asset_type == AssetType.TECHNOLOGY.value, ResearchAsset.review != ReviewState.IGNORED.value)
        .order_by(ResearchAsset.key)
    )
    found: Dict[str, List[str]] = {}

    for key, value in rows:
        for product in {plain(key), *PUBLISHED_AS.get(key, ()), *PRODUCTS.get(key, ())}:
            found.setdefault(product, []).append(value)

    return found


def recent_view(query: Query, at: Optional[str], inventory: Dict[str, List[str]], limit: int) -> Dict[str, Any]:
    """
    How many CVEs were new when NVD was last read, and the latest ones,
    those of a technology in the inventory first.

    Args:
        query: Runs a read-only query on the library.
        at: When NVD was last read.
        inventory: Product names and what the inventory calls them.
        limit: Most CVEs listed.
    """

    if at is None:
        return {'as_of': None, 'last_7_days': 0, 'last_30_days': 0, 'matching': 0, 'without_product': 0, 'items': []}

    week = (datetime.fromisoformat(at) - timedelta(days=7)).strftime(STAMP)
    counts = query('SELECT COUNT(*), COALESCE(SUM(published >= ?), 0), COALESCE(SUM(cve_id NOT IN (SELECT cve_id FROM recent_products)), 0) FROM recent', (week,))[0]
    matches: Dict[str, List[str]] = {}

    if inventory:
        marks = ', '.join('?' * len(inventory))

        for cve, product in query(f'SELECT cve_id, product FROM recent_products WHERE product IN ({marks}) ORDER BY product', tuple(inventory)):
            matches.setdefault(cve, []).extend(name for name in inventory[product] if name not in matches.get(cve, []))

    rows = query(f'SELECT {", ".join(f"r.{name}" for name in FIELDS)}, k.cve_id IS NOT NULL, e.score FROM recent r LEFT JOIN kev k ON k.cve_id = r.cve_id LEFT JOIN epss e ON e.cve_id = r.cve_id ORDER BY r.published DESC, r.cve_id DESC')
    rows.sort(key=lambda row: row[0] not in matches)

    return {
        'as_of':           at,
        'last_7_days':     counts[1],
        'last_30_days':    counts[0],
        'matching':        len(matches),
        'without_product': counts[2],
        'items': [
            {**dict(zip(FIELDS, row)), 'published': f'{row[1]}Z', 'exploited': bool(row[-2]), 'epss': row[-1], 'technologies': matches.get(row[0], [])}
            for row in rows[:limit]
        ],
    }
