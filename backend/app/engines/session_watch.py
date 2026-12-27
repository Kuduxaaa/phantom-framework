"""
Whether a scan is still signed in, told from how the site behaves
(`docs/guides/scans.md`).

No address or word says reliably that it ends a session: it may be
`/logout`, `/gasvla.asp` or a number. So one page of the site is opened
with the session and without it, and what differs between the two answers
is remembered: where the request ends up, its status, or words only a
signed-in user sees. The same page asked again later shows which of the
two the site now takes the scan for. An address after which the scan is a
stranger has ended the session, whatever it is called: it is left alone
from then on, and the account's login recipe signs in again. Without one
the scan waits for the user to give it a new session.
"""

import asyncio
import re

from dataclasses import dataclass
from typing import Awaitable, Callable, FrozenSet, List, Optional, Sequence, Set, Tuple
from urllib.parse import urlsplit

from app.core.sessions.profile import ProfileValues
from app.engines.http import SESSION_LIMIT, ScopedHTTPClient, SessionRejected, address_key


MAX_TRIES = 8
"""
Pages compared before giving up on telling the two apart.
"""

MAX_RENEWALS = 5

CHECK_EVERY = 30.0
"""
Seconds between two checks of the session while a stage tests.
"""

READ = 200_000

STILL_THERE = 0.5
"""
Share of the signed-in words that must still be on the page.
"""

WORD = re.compile(r'\w{2,}')

Renewal = Callable[[], Awaitable[Optional[ProfileValues]]]

Ask = Callable[[str], Awaitable[bool]]

Log = Callable[[str, str], Awaitable[None]]


class SessionLost(SessionRejected):
    """
    The site no longer takes the scan for a signed-in user, and nothing
    can sign it in again.
    """


@dataclass(frozen=True)
class View:
    """
    A page as one visitor gets it.

    Attributes:
        place: Status and the path the request ended up at.
        words: Words of the answer.
    """

    place: Tuple[int, str]
    words: FrozenSet[str]


@dataclass(frozen=True)
class Marker:
    """
    A page that tells a signed-in visitor from a stranger.
    """

    url:      str
    signed:   Tuple[int, str]
    stranger: Tuple[int, str]
    words:    FrozenSet[str]


class SessionWatch:
    """
    Follows the session of one scan.

    Attributes:
        http: The scan's client, which carries the session.
        stranger: A client with the same limits and no session.
        renew: Signs in again and returns the new values; None when the
            scan was given a session that only the user can renew.
        ask: Tells the user why the session is lost and waits; False when
            nobody answered. None when there is no one to ask.
        marker: The page that tells the two apart, once one is found.
        ended_by: Addresses after which the scan was signed out.
    """

    def __init__(self, http: ScopedHTTPClient, stranger: ScopedHTTPClient, log: Log, renew: Optional[Renewal] = None, ask: Optional[Ask] = None):
        self.http = http
        self.stranger = stranger
        self.renew = renew
        self.ask = ask
        self.marker: Optional[Marker] = None
        self.ended_by: List[str] = []
        self.renewals = 0
        self._log = log
        self._tried: Set[str] = set()
        self._changed = False
        self._checking = asyncio.Lock()
        self._renewing = asyncio.Lock()

    def replaced(self) -> None:
        """
        The user gave the scan another session: it may be another person's,
        whose pages say other words, and the recipe is not theirs.
        """

        self.renew = None
        self._changed = True

    async def _view(self, client: ScopedHTTPClient, url: str) -> Optional[View]:
        """
        The page as a client gets it; None when nothing answered.
        """

        response = await client.request('GET', url, follow=True)

        if not response.get('status_code') or response.get('blocked'):
            return None

        return View(
            place = (int(response['status_code']), urlsplit(response.get('url') or url).path or '/'),
            words = frozenset(WORD.findall(str(response.get('body') or '')[:READ])),
        )

    async def learn(self, urls: Sequence[str], extra: int = 0) -> bool:
        """
        Look for a page that tells the two apart, until one is found. The
        stranger asks between two signed-in requests, so what changes with
        every answer (a token, the time) is not taken for a difference.

        Args:
            urls: Pages to compare, best first.
            extra: Pages to allow beyond the usual budget. A curated set of
                likely-telling addresses (an API the crawl reached) is worth
                trying even after the as-they-come checks during a crawl have
                spent the budget on pages that turned out to be the same for
                everyone, so this call reserves its own allowance.
        """

        limit = MAX_TRIES + extra

        for url in urls:
            if self.marker is not None or len(self._tried) >= limit:
                break

            if url in self._tried:
                continue

            self._tried.add(url)

            first = await self._view(self.http, url)
            other = await self._view(self.stranger, url)
            again = await self._view(self.http, url)

            if first is None or other is None or again is None or first.place != again.place:
                continue

            words = (first.words & again.words) - other.words

            if first.place != other.place or words:
                self.marker = Marker(url, first.place, other.place, words)

        return self.marker is not None

    async def _taken_for_stranger(self) -> bool:
        view = await self._view(self.http, self.marker.url)

        if view is None or view.place != self.marker.stranger:
            return False

        if self.marker.signed != self.marker.stranger:
            return True

        return len(view.words & self.marker.words) < STILL_THERE * len(self.marker.words)

    async def alive(self) -> bool:
        """
        Whether the site still takes the scan for a signed-in user. An
        answer like neither of the two (an error, a rate limit) does not
        count against it. A session the user has just given is first
        compared with a stranger anew.
        """

        if self._changed and self.marker is not None:
            self._changed = False
            known, self.marker = self.marker, None
            self._tried.discard(known.url)

            if await self.learn([known.url]):
                return True

            self.marker = known

        return self.marker is None or not (await self._taken_for_stranger() and await self._taken_for_stranger())

    async def check(self, when: str) -> None:
        """
        Sign in again if the session has ended.

        Raises:
            SessionLost: It ended and nobody signed in again.
        """

        async with self._checking:
            if not await self.alive():
                await self.lost([], when)

    async def during(self, when: str, done: asyncio.Event) -> None:
        """
        Check the session now and then until `done`, and once more then, so
        a long stage does not go on signed out.

        Raises:
            SessionLost: It ended and nobody signed in again.
        """

        while not done.is_set():
            try:
                await asyncio.wait_for(done.wait(), CHECK_EVERY)

            except TimeoutError:
                pass

            await self.check(when)

    async def refused(self, reason: str) -> bool:
        """
        The site keeps refusing the session: sign in again with the recipe,
        or ask the user. Requests refused at the same time wait for one
        answer.

        Returns:
            Whether the scan has a session to go on with.
        """

        async with self._renewing:
            if self.http.auth_streak < SESSION_LIMIT:
                return True

            values = await self._recipe()

            if values is not None:
                self.http.profile = values
                await self._log('warn', f'{reason}; signed in again')

            elif self.ask is None or not await self.ask(reason):
                return False

            self.http.auth_streak = 0

            return True

    async def _recipe(self) -> Optional[ProfileValues]:
        if self.renew is None or self.renewals >= MAX_RENEWALS:
            return None

        self.renewals += 1

        return await self.renew()

    async def lost(self, addresses: Sequence[str], when: str = '') -> None:
        """
        The session has ended: remember what ended it and sign in again,
        with the recipe or with what the user gives.

        Args:
            addresses: What ended it, as far as it is known.
            when: Where in the scan, when no address is known.

        Raises:
            SessionLost: Nobody signed in again.
        """

        named = [address_key(url) for url in addresses]

        for name in named:
            if name not in self.ended_by:
                self.ended_by.append(name)

        self.http.avoid.update(named)
        cause = f'{", ".join(named[:5])} ended the session of this scan' if len(named) == 1 else f'the session of this scan ended after one of {", ".join(named[:10])}' if named else f'the session of this scan ended{when}'
        values = await self._recipe()

        if values is not None:
            self.http.profile = values

            if await self.alive():
                await self._log('warn', f'{cause[:1].upper()}{cause[1:]}; signed in again and going on without it' if named else f'{cause[:1].upper()}{cause[1:]}; signed in again')

                return

        reason = f'{cause[:1].upper()}{cause[1:]}'

        while self.ask is not None and await self.ask(reason):
            if await self.alive():
                return

            reason = 'The site still takes the scan for a stranger; the session it was given is not signed in'

        kept = ' It is left alone in the next scan of this target.' if named else ''
        self.http.stopped = SessionLost(f'Stopped: {cause}.{kept} Sign in again, give the scan the new session, and re-run it. An account with a login recipe signs itself in.')

        raise self.http.stopped
