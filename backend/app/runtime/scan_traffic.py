"""
What a running scan is sending (`docs/guides/scans.md`, "Watch it work"):
the last requests with their answers, and the pages of the site as they
turn up. Kept in memory while the scan runs, announced in batches as
`scan.traffic`, and saved with the scan's summary when it ends.

Addresses pass the credential redactor before they are kept. Headers and
bodies are never part of it; they are in the history, which a request
points to once it is written there.
"""

import asyncio
import time

from collections import deque
from typing import Any, Deque, Dict, Iterable, List, Optional, Tuple
from urllib.parse import parse_qsl, urljoin, urlsplit

from app.core.events import EventBus
from app.core.redaction.text import redact_text
from app.core.scan_coverage import RequestCoverage


KEPT_REQUESTS = 300

STORED_REQUESTS = 200

MAX_PAGES = 1_000

MAX_PARAMS = 12

URL_SHOWN = 400

INTERVAL = 0.3

PROBED = frozenset({200, 401, 403})
"""
Answers that make an address a signature guessed a page of the site.
"""


CHECKS = frozenset({'reflection', 'injection', 'nosqli', 'redirect', 'traversal', 'ssti'})
"""
Stages that only test what the crawl found. An address of theirs that is
not known yet carries a test value in its path, so it is no page.
"""

GUESSING = CHECKS | {'signature'}


def is_page(status: Optional[int], stage: str) -> bool:
    if not status:
        return False

    return status in PROBED if stage == 'signature' else status < 400 or status in (401, 403, 405)


class ScanTraffic:
    """
    The traffic of one scan.

    Attributes:
        stage: The engine at work, set by the runner.
        sent: Requests so far.
    """

    def __init__(self, bus: EventBus, scan_id: int):
        self._bus = bus
        self._scan_id = scan_id
        self._requests: Deque[Dict[str, Any]] = deque(maxlen=KEPT_REQUESTS)
        self._pages: Dict[str, Dict[str, Any]] = {}
        # The request that established each page can outlive the rolling
        # list, even when the full HTTP history is off or at its limit.
        self._first: Dict[str, Dict[str, Any]] = {}
        self._flow_ids: List[int] = []
        self._fresh: Deque[Dict[str, Any]] = deque(maxlen=KEPT_REQUESTS)
        self._changed: Dict[str, Dict[str, Any]] = {}
        self._links: List[Tuple[int, int]] = []
        self._timer: Optional[asyncio.Task] = None
        self.coverage = RequestCoverage()
        self.stage = ''
        self.sent = 0

    def exchange(self, exchange: Dict[str, Any], *, observe_auth: bool = True) -> Dict[str, Any]:
        """
        Take in an exchange of the scan's HTTP client.

        Returns:
            Its row, which the history links to a flow later.
        """

        response = exchange.get('response') or {}
        headers = response.get('headers') or {}
        mime = next((str(value) for name, value in headers.items() if name.lower() == 'content-type'), '')
        status = response.get('status_code') or None
        if observe_auth and self.stage == 'crawler' and status:
            location = next((str(value) for name, value in headers.items() if name.lower() == 'location'), '')
            self.coverage.observe_crawler_response(exchange['url'], status, mime, location, response.get('body') or '')

        return self.add(
            method   = exchange.get('method') or 'GET',
            url      = exchange['url'],
            status   = status,
            duration = int(float(response.get('elapsed') or 0) * 1000),
            size     = len(response.get('raw') or ''),
            mime     = mime,
        )

    async def flow(self, flow: Any) -> None:
        """
        Take in a request the research sent, already in the history.
        """

        self.add(method=flow.method, url=flow.url, status=flow.status_code, duration=flow.duration_ms or 0, size=flow.response_size, mime=flow.mime_type or '', flow_id=flow.id)

    def add(self, method: str, url: str, status: Optional[int], duration: int, size: int, mime: str, flow_id: Optional[int] = None) -> Dict[str, Any]:
        self.sent += 1
        self.coverage.observe(self.stage, method, url, status)

        row = {
            'n':           self.sent,
            'ts':          time.time(),
            'stage':       self.stage,
            'method':      method.upper()[:16],
            'url':         redact_text(url)[:URL_SHOWN],
            'status':      status,
            'duration_ms': duration,
            'size':        size,
            'flow_id':     flow_id,
        }

        self._requests.append(row)
        self._fresh.append(row)

        if flow_id is not None:
            self._flow_ids.append(flow_id)

        if is_page(status, self.stage):
            self._page(url, status, mime, row)

        self._soon()

        return row

    def linked(self, pairs: Iterable[Tuple[Dict[str, Any], int]]) -> None:
        """
        The history wrote these rows; remember under which flow.
        """

        for row, flow_id in pairs:
            row['flow_id'] = flow_id
            self._flow_ids.append(flow_id)
            self._links.append((row['n'], flow_id))

        self._soon()

    def _page(self, url: str, status: Optional[int], mime: str, row: Dict[str, Any]) -> None:
        parts = urlsplit(url)
        address = redact_text(f'{parts.scheme}://{parts.netloc.rpartition("@")[2]}{parts.path or "/"}')[:URL_SHOWN]
        page = self._pages.get(address)

        if page is None:
            if self.stage in CHECKS or len(self._pages) >= MAX_PAGES:
                return

            page = {'url': address, 'status': status, 'mime': '', 'hits': 0, 'params': [], 'stage': self.stage}
            self._pages[address] = page
            self._first[address] = row

        page['hits'] += 1

        if self.stage not in GUESSING or page['stage'] == 'signature':
            page['status'] = status
            page['mime'] = mime.split(';')[0].strip()[:80] or page['mime']

        if self.stage not in GUESSING:
            names = (name[:60] for name, _value in parse_qsl(parts.query, keep_blank_values=True))
            page['params'] = list(dict.fromkeys([*page['params'], *names]))[:MAX_PARAMS]

        self._changed[address] = page

    def takes(self, base_url: str, paths: Iterable[str]) -> None:
        """
        Add the parameters the crawler found, forms included, to the
        pages that take them.

        Args:
            base_url: Where the scan started.
            paths: Its injection paths, such as `/search?q={{payload}}`.
        """

        for path in paths:
            parts = urlsplit(urljoin(base_url, path))
            address = redact_text(f'{parts.scheme}://{parts.netloc.rpartition("@")[2]}{parts.path or "/"}')[:URL_SHOWN]
            page = self._pages.get(address)

            if page is not None:
                names = (name[:60] for name, _value in parse_qsl(parts.query, keep_blank_values=True))
                page['params'] = list(dict.fromkeys([*page['params'], *names]))[:MAX_PARAMS]
                self._changed[address] = page

    def _soon(self) -> None:
        """
        Announce what is new shortly, with whatever follows it.
        """

        if self._timer is None or self._timer.done():
            self._timer = asyncio.create_task(self._later())

    async def _later(self) -> None:
        await asyncio.sleep(INTERVAL)
        await self.announce()

    async def announce(self) -> None:
        if not (self._fresh or self._changed or self._links):
            return

        data = {
            'scan_id':  self._scan_id,
            'sent':     self.sent,
            'requests': [dict(row) for row in self._fresh],
            'pages':    [{**page, 'params': list(page['params'])} for page in self._changed.values()],
            'links':    [list(link) for link in self._links],
        }

        self._fresh.clear()
        self._changed.clear()
        self._links.clear()

        await self._bus.emit('scan.traffic', data)

    async def close(self) -> None:
        """
        Announce the rest; nothing follows.
        """

        if self._timer is not None:
            self._timer.cancel()

        await self.announce()

    def snapshot(self, requests: int = KEPT_REQUESTS) -> Dict[str, Any]:
        return {
            # Internal lookup data for the page endpoint, excluded by ScanTrafficRead.
            'flow_ids': list(self._flow_ids),
            'first':    {url: dict(row) for url, row in self._first.items() if row['flow_id'] is None},
            'sent':     self.sent,
            'requests': [dict(row) for row in list(self._requests)[-requests:]],
            'pages':    [{**page, 'params': list(page['params'])} for page in self._pages.values()],
        }
