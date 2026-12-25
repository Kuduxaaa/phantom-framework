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
from then on, and the account's login recipe signs in again.
"""

import re

from dataclasses import dataclass
from typing import Awaitable, Callable, FrozenSet, List, Optional, Sequence, Set, Tuple
from urllib.parse import urlsplit

from app.core.sessions.profile import ProfileValues
from app.engines.http import ScopedHTTPClient, SessionRejected, address_key


MAX_TRIES = 8
"""
Pages compared before giving up on telling the two apart.
"""

MAX_RENEWALS = 5

READ = 200_000

STILL_THERE = 0.5
"""
Share of the signed-in words that must still be on the page.
"""

WORD = re.compile(r'\w{2,}')

Renewal = Callable[[], Awaitable[Optional[ProfileValues]]]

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
        marker: The page that tells the two apart, once one is found.
        ended_by: Addresses after which the scan was signed out.
    """

    def __init__(self, http: ScopedHTTPClient, stranger: ScopedHTTPClient, log: Log, renew: Optional[Renewal] = None):
        self.http = http
        self.stranger = stranger
        self.renew = renew
        self.marker: Optional[Marker] = None
        self.ended_by: List[str] = []
        self.renewals = 0
        self._log = log
        self._tried: Set[str] = set()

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

    async def learn(self, urls: Sequence[str]) -> bool:
        """
        Look for a page that tells the two apart, until one is found. The
        stranger asks between two signed-in requests, so what changes with
        every answer (a token, the time) is not taken for a difference.
        """

        for url in urls:
            if self.marker is not None or len(self._tried) >= MAX_TRIES:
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
        count against it.
        """

        return self.marker is None or not (await self._taken_for_stranger() and await self._taken_for_stranger())

    async def lost(self, addresses: Sequence[str], when: str = '') -> ProfileValues:
        """
        The session has ended: remember what ended it and sign in again.

        Args:
            addresses: What ended it, as far as it is known.
            when: Where in the scan, when no address is known.

        Returns:
            The new values of the account.

        Raises:
            SessionLost: Nobody but the user can sign in again.
        """

        named = [address_key(url) for url in addresses]

        for name in named:
            if name not in self.ended_by:
                self.ended_by.append(name)

        self.http.avoid.update(named)
        cause = f'{", ".join(named[:5])} ended the session of this scan' if len(named) == 1 else f'the session of this scan ended after one of {", ".join(named[:10])}' if named else f'the session of this scan ended{when}'
        values = None

        if self.renew is not None and self.renewals < MAX_RENEWALS:
            self.renewals += 1
            values = await self.renew()

        if values is not None:
            self.http.profile = values

            if await self.alive():
                await self._log('warn', f'{cause[:1].upper()}{cause[1:]}; signed in again and going on without it' if named else f'{cause[:1].upper()}{cause[1:]}; signed in again')

                return values

        kept = ' It is left alone in the next scan of this target.' if named else ''
        self.http.stopped = SessionLost(f'Stopped: {cause}.{kept} Sign in again, give the scan the new session, and re-run it. An account with a login recipe signs itself in.')

        raise self.http.stopped
