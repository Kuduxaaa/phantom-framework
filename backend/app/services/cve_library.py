"""
The local CVE library (`docs/guides/findings.md`, "CVE enrichment"): CISA's catalog of
exploited vulnerabilities, FIRST's EPSS score of every CVE and the CVEs
NVD published lately, kept in one SQLite file so they can be searched and
read offline.

An update downloads both feeds and builds a new file beside the old one,
which it replaces only when both were read, so a failed update leaves
the library as it was. NVD fails more often than the feeds: then the new
CVEs of the last good reading are kept, with their own date.
"""

import asyncio
import csv
import gzip
import io
import json
import os
import re
import sqlite3
import zlib

from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Set

import httpx

from app.core.exceptions import ConflictError, InvalidStateError
from app.core.findings.cve import KEV_URL, normal_cve
from app.services.cve_recent import FIELDS as RECENT, read_recent, recent_view, store_recent
from app.utils.logger import logger


EPSS_FEED_URL = 'https://epss.empiricalsecurity.com/epss_scores-current.csv.gz'

FILE = 'cve-library.db'

TIMEOUT = 60.0

MAX_DOWNLOAD = 64 * 1_048_576

MAX_UNPACKED = 256 * 1_048_576

COLUMNS = ('cve_id', 'date_added', 'due_date', 'ransomware', 'vendor', 'product', 'name', 'action')

UPDATING = asyncio.Lock()

SELECT = f'SELECT {", ".join(f"k.{name}" for name in COLUMNS)}, e.score, e.percentile FROM kev k LEFT JOIN epss e ON e.cve_id = k.cve_id'


def unpack(data: bytes) -> str:
    """
    The text of a gzip feed, refused when it grows past the limit.

    Raises:
        ValueError: Not gzip, or too large.
    """

    try:
        with gzip.GzipFile(fileobj=io.BytesIO(data)) as source:
            text = source.read(MAX_UNPACKED + 1)
    except (OSError, EOFError, zlib.error) as error:
        raise ValueError('The EPSS feed is not a gzip file') from error

    if len(text) > MAX_UNPACKED:
        raise ValueError('The EPSS feed is too large')

    return text.decode('utf-8')


def read_feeds(kev: bytes, epss: bytes) -> Dict[str, Any]:
    """
    Rows of both feeds.

    Raises:
        ValueError: A feed is not what it should be, or is empty.
    """

    catalog = json.loads(kev)
    exploited = [
        (cve, item.get('dateAdded'), item.get('dueDate'), item.get('knownRansomwareCampaignUse'), item.get('vendorProject'), item.get('product'), item.get('vulnerabilityName'), item.get('requiredAction'))
        for item in (catalog.get('vulnerabilities') if isinstance(catalog, dict) else None) or []
        if isinstance(item, dict) and (cve := normal_cve(item.get('cveID')))
    ]
    text = unpack(epss)
    dated = re.search(r'score_date:(\d{4}-\d{2}-\d{2})', text[:300])
    rows = csv.DictReader(line for line in text.splitlines() if not line.startswith('#'))
    scores = [(cve, float(row['epss']), float(row['percentile'])) for row in rows if (cve := normal_cve(row.get('cve')))]

    if not exploited or not scores:
        raise ValueError('A feed came back empty')

    return {'kev': exploited, 'epss': scores, 'kev_date': str(catalog.get('dateReleased') or '')[:10] or None, 'epss_date': dated.group(1) if dated else None}


def build(path: Path, feeds: Dict[str, Any], recent: Optional[Dict[str, Any]], failed: bool) -> None:
    """
    Write a new library and put it in the place of the old one.
    """

    path.parent.mkdir(parents=True, exist_ok=True)
    fresh = path.with_suffix('.new')
    fresh.unlink(missing_ok=True)

    with closing(sqlite3.connect(fresh)) as store:
        store.execute(f'CREATE TABLE kev ({", ".join(COLUMNS)}, PRIMARY KEY (cve_id))')
        store.execute('CREATE TABLE epss (cve_id TEXT PRIMARY KEY, score REAL, percentile REAL) WITHOUT ROWID')
        store.execute('CREATE TABLE facts (name TEXT PRIMARY KEY, value TEXT)')
        store.executemany(f'INSERT OR REPLACE INTO kev VALUES ({", ".join("?" * len(COLUMNS))})', feeds['kev'])
        store.executemany('INSERT OR REPLACE INTO epss VALUES (?, ?, ?)', feeds['epss'])
        store.executemany('INSERT INTO facts VALUES (?, ?)', [
            ('updated_at', datetime.now(timezone.utc).isoformat()),
            ('kev_date', feeds['kev_date']),
            ('epss_date', feeds['epss_date']),
            ('recent_at', recent['at'] if recent else None),
            ('recent_failed', '1' if failed else None),
        ])
        store_recent(store, recent or {'rows': [], 'products': []})
        store.commit()

    os.replace(fresh, path)


class CveLibrary:
    """
    Read, search and update the library.
    """

    def __init__(self, folder: Path, transport: Optional[httpx.AsyncBaseTransport] = None):
        self.path = Path(folder) / FILE
        self.transport = transport

    def query(self, sql: str, values: tuple = ()) -> List[tuple]:
        """
        Rows of a read-only query; none before the first update.
        """

        if not self.path.is_file():
            return []

        with closing(sqlite3.connect(f'{self.path.resolve().as_uri()}?mode=ro', uri=True)) as store:
            return store.execute(sql, values).fetchall()

    def facts(self) -> Dict[str, Optional[str]]:
        return dict(self.query('SELECT name, value FROM facts'))

    def kept_recent(self) -> Optional[Dict[str, Any]]:
        """
        The new CVEs of the last good reading, None when there was none.
        """

        at = self.facts().get('recent_at')

        if at is None:
            return None

        return {'at': at, 'rows': self.query(f'SELECT {", ".join(RECENT)} FROM recent'), 'products': self.query('SELECT cve_id, product FROM recent_products')}

    def recent(self, inventory: Dict[str, List[str]], limit: int) -> Dict[str, Any]:
        """
        The CVEs published lately, those of the inventory's products first.
        """

        return recent_view(self.query, self.facts().get('recent_at'), inventory, limit)

    def status(self) -> Dict[str, Any]:
        facts = self.facts()
        counts = self.query('SELECT (SELECT COUNT(*) FROM kev), (SELECT COUNT(*) FROM epss)') or [(0, 0)]

        return {
            'updated_at': facts.get('updated_at'),
            'exploited':  counts[0][0],
            'scored':     counts[0][1],
            'kev_date':   facts.get('kev_date'),
            'epss_date':  facts.get('epss_date'),
            'recent_at':     facts.get('recent_at'),
            'recent_failed': facts.get('recent_failed') is not None,
        }

    def search(self, text: str, limit: int) -> List[Dict[str, Any]]:
        """
        Exploited vulnerabilities whose id, vendor, product or name has
        every word of `text`, newest first. A full CVE id also answers
        when it is only scored.
        """

        words = text.lower().split()[:8]
        fields = "lower(k.cve_id || ' ' || coalesce(k.vendor, '') || ' ' || coalesce(k.product, '') || ' ' || coalesce(k.name, ''))"
        where = ' AND '.join([f'instr({fields}, ?) > 0'] * len(words)) or '1'
        rows = self.query(f'{SELECT} WHERE {where} ORDER BY k.date_added DESC, k.cve_id DESC LIMIT ?', (*words, limit))
        cve = normal_cve(text)

        if not rows and cve is not None:
            rows = [(cve, *[None] * (len(COLUMNS) - 1), score, percentile) for score, percentile in self.query('SELECT score, percentile FROM epss WHERE cve_id = ?', (cve,))]

        return [{**dict(zip(COLUMNS, row)), 'exploited': row[1] is not None, 'epss': row[-2], 'percentile': row[-1]} for row in rows]

    def epss_of(self, cve: str) -> Optional[Dict[str, Any]]:
        rows = self.query('SELECT score, percentile, (SELECT value FROM facts WHERE name = ?) FROM epss WHERE cve_id = ?', ('epss_date', cve))

        return {'score': rows[0][0], 'percentile': rows[0][1], 'date': rows[0][2]} if rows else None

    def kev_of(self, cve: str) -> Optional[Dict[str, Any]]:
        rows = self.query(f'SELECT {", ".join(COLUMNS)} FROM kev WHERE cve_id = ?', (cve,))

        return {name: value for name, value in zip(COLUMNS, rows[0]) if name != 'cve_id'} if rows else None

    def exploited(self) -> Set[str]:
        """
        Every CVE the catalog lists as exploited.

        Raises:
            InvalidStateError: The library was never downloaded.
        """

        found = {row[0] for row in self.query('SELECT cve_id FROM kev')}

        if not found:
            raise InvalidStateError('Download the CVE library in Settings first; without it nothing can be called unexploited')

        return found

    async def download(self, client: httpx.AsyncClient, url: str) -> bytes:
        parts: List[bytes] = []
        size = 0

        async with client.stream('GET', url) as response:
            response.raise_for_status()

            async for part in response.aiter_bytes():
                size += len(part)

                if size > MAX_DOWNLOAD:
                    raise ValueError('The feed is too large')

                parts.append(part)

        return b''.join(parts)

    async def new_cves(self, client: httpx.AsyncClient) -> Optional[Dict[str, Any]]:
        """
        What NVD published lately, None when it could not be read.
        """

        try:
            return await read_recent(lambda url: self.download(client, url), json.loads)

        except (httpx.HTTPError, ValueError, KeyError, TypeError, AttributeError) as error:
            logger.warning('NVD did not give the new CVEs: %s', error.__class__.__name__)

            return None

    async def update(self) -> Dict[str, Any]:
        """
        Download both feeds and the new CVEs, and replace the library.
        When only NVD fails, its last good reading is kept.

        Raises:
            ConflictError: An update is already running.
            InvalidStateError: A feed could not be read; the library
                stays as it was.
        """

        if UPDATING.locked():
            raise ConflictError('The CVE library is already being updated')

        async with UPDATING:
            try:
                async with httpx.AsyncClient(transport=self.transport, timeout=TIMEOUT, follow_redirects=True) as client:
                    kev, epss = await asyncio.gather(self.download(client, KEV_URL), self.download(client, EPSS_FEED_URL))

                    feeds = await asyncio.to_thread(read_feeds, kev, epss)
                    recent = await self.new_cves(client)

                await asyncio.to_thread(build, self.path, feeds, recent or await asyncio.to_thread(self.kept_recent), recent is None)
            except (httpx.HTTPError, ValueError, KeyError, TypeError) as error:
                raise InvalidStateError(f'Could not update the CVE library: {error or error.__class__.__name__}. The copy here is unchanged') from error

        return await asyncio.to_thread(self.status)
