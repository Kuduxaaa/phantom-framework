"""
The part of a scan's crawl that runs in a real browser
(`docs/guides/scans.md`): pages of a JavaScript application are opened one
after another in a headless browser of their own, and the addresses that
exist only once their code has run (links, forms, API calls) are handed to
the crawler. The pages may read, never change data; the workspace's scope, the
engagement rules, a pause and the emergency stop apply as to every request.
"""

import asyncio
import shutil
import subprocess
import tempfile

from dataclasses import dataclass, field
from functools import partial
from pathlib import Path
from typing import Any, Awaitable, Callable, Dict, List, Optional, Set
from urllib.parse import urldefrag, urlsplit

from app.core.browser.driver import Connection, DriverError
from app.core.browser.guard import Verdict, decide
from app.core.browser.launch import arguments, find_executable, free_port
from app.core.browser.tab import Tab, header_pairs
from app.core.browser.view import LINKS
from app.core.exceptions import PhantomError
from app.core.scanners.forms import form_path
from app.core.scope import ScopePolicy
from app.core.sessions.profile import ProfileValues, apply_profile
from app.engines.http import ScopedHTTPClient
from app.engines.session_watch import SessionWatch
from app.runtime.browser_drive import browser_socket, jar
from app.runtime.side_listener import SideListener


SETTLE = 4.0

MAX_FOUND = 400

LABEL = 'Scan'


@dataclass
class PageFindings:
    """
    What the pages gave away.

    Attributes:
        pages: Pages opened.
        urls: Addresses of the same origin found in them, API calls too.
        forms: `[{path, method, inputs}]`.
        held: Requests held back because they change data.
    """

    pages: int = 0
    urls:  List[str] = field(default_factory=list)
    forms: List[Dict[str, Any]] = field(default_factory=list)
    held:  int = 0


class PageCrawlRuntime:
    """
    Opens pages of a scan in a browser of its own.

    Attributes:
        explicit: The configured executable (PHANTOM_BROWSER), if any.
        proxy: The proxy runtime the traffic goes through.
        safety: The emergency stop.
    """

    def __init__(self, explicit: Optional[str], proxy: Any, safety: Any):
        self.explicit = explicit
        self.proxy = proxy
        self.safety = safety

    def available(self) -> bool:
        return find_executable(self.explicit) is not None

    async def crawl(
        self,
        start:     str,
        policy:    ScopePolicy,
        limit:     int,
        *,
        record:    bool = False,
        headers:   Optional[Dict[str, str]] = None,
        profile:   Optional[ProfileValues] = None,
        admission: Optional[Callable[[], Optional[str]]] = None,
        gate:      Optional[Callable[[], Awaitable[Any]]] = None,
        watch:     Optional[SessionWatch] = None,
        client:    Optional[ScopedHTTPClient] = None,
    ) -> PageFindings:
        """
        Open up to `limit` pages of the start address's origin.

        `watch` follows the session of the scan: it is checked after every
        page, so the page that ends it is known exactly. `client` is the
        scan's own: a session the user gives it is taken over.

        Raises:
            SessionLost: The session ended and cannot be renewed.
            PhantomError: The browser could not be started or answered no more.
        """

        executable = find_executable(self.explicit)

        if executable is None:
            return PageFindings()

        home = Path(await asyncio.to_thread(tempfile.mkdtemp, prefix='phantom-crawl-'))
        listener: Optional[SideListener] = None
        process: Optional[subprocess.Popen] = None
        connection: Optional[Connection] = None

        try:
            listener = await self.proxy.open_side(LABEL, record)
            port = free_port()
            command = [executable, *arguments(home, f'127.0.0.1:{listener.port}', port, self.proxy.certs.leaf_pin, 'about:blank', headless=True)]
            process = subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
            connection = await Connection.connect(await browser_socket(port))

            await fill_jar(connection, profile)

            created = await connection.send('Target.createTarget', {'url': 'about:blank'})
            tab = await Tab.attach(connection, created['targetId'])

            return await self._walk(tab, start, policy, limit, dict(headers or {}), profile, admission, gate, watch, partial(fill_jar, connection), client)

        finally:
            if connection is not None:
                await connection.close()

            if process is not None:
                await asyncio.to_thread(end, process)

            if listener is not None:
                await listener.close()

            await asyncio.to_thread(shutil.rmtree, home, True)

    async def _walk(self, tab: Tab, start: str, policy: ScopePolicy, limit: int, extra: Dict[str, str], profile: Optional[ProfileValues], admission: Optional[Callable[[], Optional[str]]], gate: Optional[Callable[[], Awaitable[Any]]], watch: Optional[SessionWatch], refill: Callable[..., Awaitable[None]], client: Optional[ScopedHTTPClient] = None) -> PageFindings:
        found = PageFindings()
        origin = urlsplit(start).netloc.lower()
        signing = ProfileValues(headers=profile.headers) if profile is not None and profile.headers else None

        def judge(method: str, url: str, kind: str, body: Optional[str], main_frame: bool) -> Verdict:
            if self.safety is not None and self.safety.halted:
                return Verdict(False, 'the emergency stop is on')

            if watch is not None and watch.http.ends_session(url):
                return Verdict(False, 'it would end the session of this scan')

            verdict = decide(policy, method, url, kind, body, False, main_frame)

            if verdict.allowed and admission is not None and policy.allows(url):
                refused = admission()

                if refused is not None:
                    return Verdict(False, str(refused))

            return verdict

        def sign(url: str, headers: List[Any]) -> Optional[List[Any]]:
            if not policy.allows(url):
                return None

            if signing is None and not extra:
                return None

            pairs = header_pairs(apply_profile(headers, '', '/', signing)) if signing is not None else headers
            names = {name.lower() for name in extra}

            return [(name, value) for name, value in pairs if name.lower() not in names] + list(extra.items())

        async def take_over() -> None:
            nonlocal profile, signing

            profile = client.profile
            signing = ProfileValues(headers=profile.headers) if profile is not None and profile.headers else None
            extra.clear()
            extra.update(client.session_headers)
            await refill(profile)

        given = client.sessions if client is not None else 0

        await tab.guard(judge, sign if extra or signing or client is not None else None)
        waiting, opened, kept, shapes = [start], set(), set(), set()

        while waiting and found.pages < limit and len(kept) < MAX_FOUND:
            url = waiting.pop(0)

            if shape(url) in shapes or url in opened or (watch is not None and watch.http.ends_session(url)):
                continue

            if gate is not None:
                await gate()

            if client is not None and client.sessions != given:
                given = client.sessions
                await take_over()

            opened.add(url)
            shapes.add(shape(url))
            tab.begin()
            await refill(profile, missing=True)

            try:
                await tab.goto(url)
                await tab.settle(SETTLE)
                seen = await tab.page.evaluate(LINKS)

            except (PhantomError, TimeoutError):
                if tab.closed:
                    break

                continue

            if watch is not None and watch.marker is not None and not await watch.alive():
                await watch.lost([url])
                client = watch.http
                given = client.sessions
                await take_over()

                continue

            found.pages += 1
            found.held += len(tab.activity.held)
            calls = [item['url'] for item in tab.activity.requests if item['method'] == 'GET' and item['kind'] in ('XHR', 'Fetch', 'Document') and not item.get('blocked')]

            if watch is not None and watch.marker is None:
                await watch.learn([call for call in calls if policy.allows(call) and urlsplit(call).netloc.lower() == origin])

            for address in [*seen.get('links', []), *calls]:
                bare = urldefrag(address).url
                route = address if '#/' in address or '#!' in address else bare

                if urlsplit(address).netloc.lower() != origin or not policy.allows(bare):
                    continue

                if bare not in kept:
                    kept.add(bare)
                    found.urls.append(bare)

                if address not in calls and route not in opened:
                    waiting.append(route)

            for form in seen.get('forms', []):
                path = form_path(start, url, form['action'])
                if path is not None:
                    found.forms.append({'path': path, 'method': form['method'], 'inputs': form['inputs']})

        return found


async def fill_jar(connection: Connection, profile: Optional[ProfileValues], missing: bool = False) -> None:
    """
    Give the browser the cookies of an account.

    Args:
        missing: Only those a page has deleted; the ones the site has
            changed since stay as they are.
    """

    cookies = jar(profile)

    if cookies and missing:
        try:
            held = {item['name'] for item in (await connection.send('Storage.getCookies')).get('cookies', [])}
            cookies = [cookie for cookie in cookies if cookie['name'] not in held]

        except DriverError:
            return

    for cookie in cookies:
        try:
            await connection.send('Storage.setCookies', {'cookies': [cookie]})

        except DriverError:
            pass


def shape(url: str) -> str:
    """
    An address with its numbers and query values left out, so a list of a
    thousand products opens one of them.
    """

    parts = urlsplit(url)
    path = '/'.join('0' if piece.isdigit() else piece for piece in parts.path.split('/'))
    names: Set[str] = {pair.split('=', 1)[0] for pair in parts.query.split('&') if pair}

    return f'{parts.netloc}{path}?{"&".join(sorted(names))}#{parts.fragment if parts.fragment[:1] in ("/", "!") else ""}'


def end(process: subprocess.Popen) -> None:
    process.terminate()

    try:
        process.wait(timeout=5)

    except subprocess.TimeoutExpired:
        process.kill()
        process.wait(timeout=5)
