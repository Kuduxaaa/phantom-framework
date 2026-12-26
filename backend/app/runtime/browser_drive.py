"""
Driving the research browsers (`docs/guides/research-browser.md`).

A browser has sessions: `main` is the workspace's own profile, the others are
isolated accounts with cookies and storage of their own, each sending
through its own listener so History knows whose request it was. A session
has one page under control and at most one holder: an agent while it
works (the page is then guarded), or the user after taking over, when
agents are refused until it is given back. An agent that goes quiet lets
the page go by itself.
"""

import asyncio
import re
import time

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Set, Tuple

import aiohttp

from app.core.browser.driver import Connection, DriverError
from app.core.browser.guard import Verdict, decide
from app.core.browser.tab import Tab, header_pairs
from app.core.exceptions import InvalidStateError, InvalidValueError, NotFoundError
from app.core.scope import ScopePolicy
from app.core.sessions.profile import ProfileValues, apply_profile
from app.runtime.browser import BrowserRuntime, BrowserSession
from app.runtime.side_listener import SideListener
from app.utils.logger import logger


MAIN = 'main'

MAX_SESSIONS = 6

IDLE_SECONDS = 90.0

CONNECT_SECONDS = 12.0

NAME = re.compile(r'^[^\x00-\x1f/\\?#%]{1,64}$')

EVENT = 'browser.updated'

MOVED_SECONDS = 0.2


@dataclass
class Seat:
    """
    One session of a browser.

    Attributes:
        name: `main` or the account's name.
        context_id: Isolated DevTools context, None for `main`.
        listener: Its own proxy listener, None for `main`.
        profile_id: Session account it signs in as.
        values: That account's headers and cookies.
        policy: The workspace's scope, renewed at each step.
        trusted: Where the account's headers may go: the scope, or the
            workspace's targets and `visited` while it is off.
        visited: Hosts the user opened here themselves.
        tab: The page under control.
        holder: `agent`, `user` or None.
        by: The agent holding it, in words.
        lock: One step at a time.
    """

    name:       str
    context_id: Optional[str] = None
    listener:   Optional[SideListener] = None
    profile_id: Optional[int] = None
    values:     Optional[ProfileValues] = None
    policy:     Optional[ScopePolicy] = None
    trusted:    Optional[ScopePolicy] = None
    visited:    Set[str] = field(default_factory=set)
    tab:        Optional[Tab] = None
    holder:     Optional[str] = None
    by:         Optional[str] = None
    lock:       asyncio.Lock = field(default_factory=asyncio.Lock)
    touched:    float = field(default_factory=time.monotonic)
    watch:      Optional[asyncio.Task] = None

    @property
    def live(self) -> bool:
        return self.tab is not None and not self.tab.closed


@dataclass
class Room:
    """
    The control connection to one running browser.
    """

    browser:    BrowserSession
    connection: Connection
    seats:      Dict[str, Seat] = field(default_factory=dict)


async def browser_socket(port: int, timeout: float = CONNECT_SECONDS) -> str:
    """
    The browser-level DevTools address, once the browser answers.
    """

    deadline = time.monotonic() + timeout

    async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=3), trust_env=False) as http:
        while True:
            try:
                async with http.get(f'http://127.0.0.1:{port}/json/version') as answer:
                    address = str((await answer.json(content_type=None)).get('webSocketDebuggerUrl', ''))

                    if address.startswith(f'ws://127.0.0.1:{port}/'):
                        return address

            except (aiohttp.ClientError, TimeoutError, ValueError):
                pass

            if time.monotonic() >= deadline:
                raise InvalidStateError('The research browser does not answer; close it and open it again')

            await asyncio.sleep(0.15)


def jar(values: Optional[ProfileValues]) -> List[Dict[str, Any]]:
    """
    An account's cookies as the browser takes them.
    """

    cookies = []

    for cookie in values.cookies if values is not None else ():
        item: Dict[str, Any] = {'name': cookie.name, 'value': cookie.value, 'path': cookie.path or '/'}
        host = cookie.domain.lstrip('.')

        if cookie.host_only or host == 'localhost' or re.fullmatch(r'[\d.]+', host):
            item['url'] = f'http://{host}{item["path"]}'

        else:
            item['domain'] = f'.{host}'

        cookies.append(item)

    return cookies


class BrowserDriveRuntime:
    """
    Sessions, control and guards of the running browsers.
    """

    def __init__(self, browser: BrowserRuntime, proxy: Any, bus: Any, safety: Any):
        self.browser = browser
        self.proxy = proxy
        self.bus = bus
        self.safety = safety
        self._room: Optional[Room] = None
        self._lock = asyncio.Lock()
        self._moving: Optional[asyncio.Task] = None

    async def announce(self) -> None:
        await self.bus.emit(EVENT, {})

    def _moved(self) -> None:
        """
        Tell the live view that a page went to another address, whoever
        took it there. Moves in quick succession are told once.
        """

        async def later() -> None:
            await asyncio.sleep(MOVED_SECONDS)
            self._moving = None
            await self.announce()

        if self._moving is None:
            self._moving = asyncio.create_task(later())

    async def room(self, launch: bool = False) -> Room:
        """
        The control connection of the workspace's browser, opening the browser
        first with `launch`.

        Raises:
            InvalidStateError: The browser is not open.
        """

        async with self._lock:
            session = self.browser.session()

            if session is None and launch:
                session = await self.browser.open()

            known = self._room

            if session is None:
                if known is not None:
                    await self._forget()

                raise InvalidStateError('Open the research browser first', details={})

            if known is not None and known.browser is session and not known.connection.closed.is_set():
                return known

            await self._forget()
            connection = await Connection.connect(await browser_socket(session.debug_port))
            room = Room(session, connection, {MAIN: Seat(MAIN)})
            self._room = room

            return room

    async def _forget(self) -> None:
        room, self._room = self._room, None

        if room is None:
            return

        for seat in room.seats.values():
            if seat.watch is not None:
                seat.watch.cancel()

            if seat.listener is not None:
                await seat.listener.close()

        await room.connection.close()

    def seats(self) -> List[Seat]:
        """
        The sessions of a running browser, `main` first.
        """

        room = self._room
        session = self.browser.session()

        if session is None:
            return []

        return list(room.seats.values()) if room is not None and room.browser is session else [Seat(MAIN)]

    async def seat(self, name: str) -> Seat:
        """
        A session by name.

        Raises:
            NotFoundError: No such session is open.
        """

        room = await self.room()
        seat = room.seats.get(name)

        if seat is None:
            raise NotFoundError('Browser session', name)

        return seat

    async def open_seat(self, name: str, policy: ScopePolicy, profile_id: Optional[int] = None, values: Optional[ProfileValues] = None, record: bool = True) -> Seat:
        """
        Open an isolated session, or return the one with that name.

        Raises:
            InvalidValueError: The name cannot be used.
            InvalidStateError: Too many sessions are open.
        """

        if not NAME.match(name):
            raise InvalidValueError('A session name has up to 64 characters, without / \\ ? # or %', details={'field': 'name'})

        room = await self.room(launch=True)

        async with self._lock:
            if name in room.seats:
                return room.seats[name]

            if len(room.seats) >= MAX_SESSIONS:
                raise InvalidStateError(f'At most {MAX_SESSIONS} browser sessions are open at once; close one first', details={'limit': MAX_SESSIONS})

            listener = await self.proxy.open_side(name, record)

            try:
                created = await room.connection.send('Target.createBrowserContext', {'disposeOnDetach': True, 'proxyServer': f'http://127.0.0.1:{listener.port}', 'proxyBypassList': '<-loopback>'})

            except (DriverError, TimeoutError):
                await listener.close()
                raise

            seat = Seat(name, created['browserContextId'], listener, profile_id, values, policy)
            room.seats[name] = seat

            for cookie in jar(values):
                try:
                    await room.connection.send('Storage.setCookies', {'browserContextId': seat.context_id, 'cookies': [cookie]})

                except DriverError:
                    logger.warning('The browser refused cookie %s of session %s', cookie['name'], name)

        await self.announce()

        return seat

    async def close_seat(self, name: str) -> None:
        """
        Close an isolated session and everything in it.
        """

        if name == MAIN:
            raise InvalidStateError('Close the browser to close its main session')

        room = await self.room()
        seat = room.seats.pop(name, None)

        if seat is None:
            raise NotFoundError('Browser session', name)

        if seat.watch is not None:
            seat.watch.cancel()

        try:
            await room.connection.send('Target.disposeBrowserContext', {'browserContextId': seat.context_id}, timeout=10)

        except (DriverError, TimeoutError):
            pass

        if seat.listener is not None:
            await seat.listener.close()

        await self.announce()

    async def tab(self, seat: Seat, page_id: Optional[str] = None) -> Tab:
        """
        The page under control: the one asked for, the one already held,
        or a new one.

        Raises:
            NotFoundError: No open page has this id in this session.
        """

        room = await self.room()

        if page_id is not None and (not seat.live or seat.tab.page.target_id != page_id):
            targets = (await room.connection.send('Target.getTargets'))['targetInfos']
            default = seat.context_id is None
            others = {item.context_id for item in room.seats.values() if item.context_id}

            if not any(item['targetId'] == page_id and item['type'] == 'page' and (item.get('browserContextId') not in others if default else item.get('browserContextId') == seat.context_id) for item in targets):
                raise NotFoundError('Research browser tab', page_id)

            if seat.live:
                await seat.tab.detach()

            seat.tab = await Tab.attach(room.connection, page_id)

        if not seat.live:
            params = {'url': 'about:blank', **({'browserContextId': seat.context_id} if seat.context_id else {})}
            created = await room.connection.send('Target.createTarget', params)
            seat.tab = await Tab.attach(room.connection, created['targetId'])

        seat.tab.page.moved = self._moved

        return seat.tab

    def signer(self, seat: Seat):
        """
        Adds the account's headers to requests to trusted hosts, or None
        for a session without any (cookies are in its jar already).
        """

        values = seat.values

        if values is None or not values.headers:
            return None

        only = ProfileValues(headers=values.headers)

        def sign(url: str, headers: List[Tuple[str, str]]) -> Optional[List[Tuple[str, str]]]:
            return header_pairs(apply_profile(headers, '', '/', only)) if seat.trusted is not None and seat.trusted.allows(url) else None

        return sign

    async def hold(self, seat: Seat, holder: Optional[str], by: Optional[str] = None, changes: bool = False) -> None:
        """
        Give a session to a holder. An agent's page is guarded, with
        `changes` deciding whether it may send what changes data.
        """

        seat.holder, seat.by, seat.touched = holder, by if holder == 'agent' else None, time.monotonic()

        if not seat.live:
            return

        seat.tab.accept = changes or holder != 'agent'

        if holder == 'agent':
            def judge(method: str, url: str, kind: str, body: Optional[str], main_frame: bool) -> Verdict:
                if self.safety is not None and self.safety.halted:
                    return Verdict(False, 'the emergency stop is on')

                return decide(seat.policy, method, url, kind, body, changes, main_frame)

            await seat.tab.guard(judge, self.signer(seat))

        else:
            await seat.tab.guard(None, self.signer(seat))

    def rest(self, seat: Seat) -> None:
        """
        Let the page go once its agent has been quiet for a while.
        """

        if seat.watch is not None:
            seat.watch.cancel()

        async def later() -> None:
            await asyncio.sleep(IDLE_SECONDS)

            if seat.holder == 'agent' and not seat.lock.locked():
                try:
                    await self.hold(seat, None)

                except (DriverError, TimeoutError):
                    pass

                await self.announce()

        seat.watch = asyncio.create_task(later())

    async def release(self, name: str) -> Seat:
        seat = await self.seat(name)
        await self.hold(seat, None)
        await self.announce()

        return seat

    async def cookies(self, seat: Seat) -> List[Dict[str, Any]]:
        """
        The session's cookies.
        """

        room = await self.room()

        return list((await room.connection.send('Storage.getCookies', {'browserContextId': seat.context_id} if seat.context_id else {})).get('cookies', []))

    async def halt(self) -> int:
        """
        Take every page away from its agent and stop it loading; how many.
        """

        stopped = 0

        for room in [self._room] if self._room is not None else []:
            for seat in room.seats.values():
                if seat.holder != 'agent':
                    continue

                stopped += 1

                try:
                    if seat.live:
                        await seat.tab.page.session.send('Page.stopLoading', timeout=5)

                    await self.hold(seat, None)

                except (DriverError, TimeoutError):
                    seat.holder, seat.by = None, None

            await self.announce()

        return stopped

    async def forget(self) -> None:
        """
        Drop the control connection (the browser is being closed).
        """

        async with self._lock:
            await self._forget()

    async def close(self) -> None:
        await self.forget()
