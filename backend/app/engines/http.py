"""
Scope-enforcing HTTP client for engines.

Every request an engine makes goes through this client. Requests to hosts
outside the workspace scope are refused before any packet is sent, so a crawler
following an external link or a template with an absolute URL can never
touch an out-of-scope system.

Redirects are never followed by the underlying transport. When a scan asks
for redirects, this client follows them itself and checks every hop against
the scope, so an in-scope host cannot bounce a request to an internal or
third-party address. A hop must also keep the port the scan started on (a
default-port upgrade or downgrade aside), so an open redirect cannot reach a
different service on a non-default port of an in-scope host.
"""

from typing import Any, Awaitable, Callable, Dict, Optional, Set
from urllib.parse import unquote, urljoin, urlsplit

from app.core.pacing import Pace
from app.core.scanners.http_client import HTTPClient
from app.core.sessions.cookies import SessionCookies
from app.core.sessions.profile import ProfileValues
from app.core.scope import ScopePolicy, extract_host
from app.core.scope_resolve import resolved_refusal
from app.core.sign_out import signs_out


REDIRECT_STATUSES = {301, 302, 303, 307, 308}
MAX_REDIRECTS = 10


def _header(headers: Dict[str, str], name: str) -> Optional[str]:
    """
    Case-insensitive header lookup.

    Args:
        headers: Response headers.
        name: Lower-case header name.

    Returns:
        Header value or None.
    """

    for key, value in headers.items():
        if key.lower() == name:
            return value

    return None


def _port(url: str) -> int:
    """
    The port a URL reaches, its scheme's default when none is named.
    """

    parts = urlsplit(url)

    return parts.port or (443 if parts.scheme == 'https' else 80)


def _same_port(target: str, start: str) -> bool:
    """
    Whether a redirect may stay in scope by port. A hop keeps the port the
    scan started on; an upgrade or downgrade between the default ports
    (`http` 80 and `https` 443) is allowed, so a different service on a
    non-default port of an in-scope host is never reached by a redirect.
    """

    here, there = _port(start), _port(target)

    return here == there or (here in (80, 443) and there in (80, 443))


def _names(host: str, url: str, headers: Optional[Dict[str, str]], body: Optional[str]) -> bool:
    """
    Whether a request itself named a host, encoded or not.

    Args:
        host: Lower-case host an answer redirected to.
        url: Address that was requested.
        headers: Extra headers it was sent with.
        body: Body it was sent with.
    """

    said = '\n'.join([url, *(headers or {}).values(), body or ''])

    return any(host in text.lower() for text in (said, unquote(said), unquote(unquote(said))))


AUTH_STATUSES = frozenset({401, 407, 419, 440})

SESSION_LIMIT = 25
"""
Answers in a row refusing a session given to the scan (`Authorization` or
`Cookie` in its headers) before the scan stops instead of going on
blindly.
"""


class ScanStopped(Exception):
    """
    The scan cannot go on: what is left of it would not be sent.
    """


class SessionRejected(ScanStopped):
    """
    The session the scan was given is no longer accepted.
    """


class TestingRefused(ScanStopped):
    """
    The engagement rules refuse the scan's requests from here on: the
    daily budget is spent, active testing was turned off or its hours are
    over.
    """

    __test__ = False

    def __init__(self, reason: str):
        self.reason = reason
        super().__init__(f'Stopped early: {reason}. What was found until then is kept, but the scan did not cover everything.')


def address_key(url: str) -> str:
    """
    Path and query of an address, as it is remembered and shown.
    """

    parts = urlsplit(url)

    return (parts.path or '/') + (f'?{parts.query}' if parts.query else '')


class ScopedHTTPClient(HTTPClient):
    """
    HTTPClient that blocks out-of-scope hosts, including on redirects.

    Attributes:
        policy: Where this scan may send: the workspace's scope, or the
            scanned site while the scope is off. It may change under way.
        start: The address being scanned; a scope that no longer allows it
            stops the scan (`TestingRefused`).
        stopped: What stopped the scan; every later request raises it too,
            so signatures still running end at once.
        blocked_hosts: Hosts that were refused during this scan.
        outside_hosts: Those of them the site led to, without the ones a
            request named itself, as a redirect or SSRF check does.
        follow: Whether redirects should be followed (scope-checked).
        admission: Engagement gate asked before every request and
            redirect hop; returns why it is refused, or None.
        refusal: Why the engagement gate refused a request; the first
            refusal stops the scan (`TestingRefused`).
        recorder: Called with every exchange actually sent (each
            redirect hop too), to keep it in the history.
        auth_streak: Answers in a row refusing the scan's session;
            reaching `SESSION_LIMIT` stops the scan (`SessionRejected`),
            unless `refused` brings a new one.
        refused: Told why the session is refused; True once the scan has
            a session to go on with, and the request is sent again.
        sessions: How often the user gave the scan a new session.
        gate: Awaited before every request; a paused scan waits here
            until it is resumed or cancelled.
        pace: Awaited before every request and redirect hop when the scan
            is limited to so many a second.
        avoid: Addresses (path and query) known to end the session.
        spared: Sign-out addresses left alone, because the scan works in a
            session they would end.
        profile: Session account every request signs in as (headers and
            the cookies of its jar matching the request), or None.
    """

    def __init__(
        self,
        policy:           ScopePolicy,
        follow_redirects: bool = False,
        admission:        Optional[Callable[[], Optional[str]]] = None,
        recorder:         Optional[Callable[[Dict[str, Any]], Awaitable[None]]] = None,
        gate:             Optional[Callable[[], Awaitable[None]]] = None,
        profile:          Optional[ProfileValues] = None,
        pace:             Optional[Pace] = None,
        start:            Optional[str] = None,
        **kwargs:         Any,
    ):
        defaults = dict(kwargs.pop('headers', None) or {})
        self._initial_cookie = _header(defaults, 'cookie') or ''
        self.default_headers = {k: v for k, v in defaults.items() if k.lower() != 'cookie'}
        self._cookie_host = urlsplit(start).hostname if start else None
        super().__init__(follow_redirects=False, headers=self.default_headers, session_cookies=SessionCookies(), **kwargs)

        self.recorder = recorder

        self.policy = policy
        self.follow = follow_redirects
        self.admission = admission
        self.gate = gate
        self.pace = pace
        self.profile = profile
        self.start = start
        self.stopped: Optional[ScanStopped] = None
        self.refusal: Optional[str] = None
        self.blocked_hosts: Set[str] = set()
        self.outside_hosts: Set[str] = set()
        self.off_port: Set[str] = set()
        self.with_session = profile is not None or any(name.lower() in ('authorization', 'cookie') for name in defaults)
        self.auth_streak = 0
        self.refused: Optional[Callable[[str], Awaitable[bool]]] = None
        self.sessions = 0
        self.avoid: Set[str] = set()
        self.spared: Set[str] = set()

    async def _sent(self, method: str, url: str, headers: Optional[Dict[str, str]], body: Optional[str]) -> Dict[str, Any]:
        """
        Send one request and hand the exchange to the recorder. It is sent
        again when the session was refused and the scan got a new one.
        """

        while True:
            signed = self._signed(url, headers)
            response = await super().request(method, url, headers=signed, body=body)
            sent = response.pop('sent_headers', None) or list({**self.default_headers, **(signed or {})}.items())

            if self.recorder is not None and not response.get('blocked'):
                await self.recorder({'method': method, 'url': url, 'headers': sent, 'body': body, 'response': response})

            if not await self._session_renewed(response.get('status_code')):
                return response

            self._still_allowed()
            self._admit()

    @property
    def session_headers(self) -> Dict[str, str]:
        """
        The headers the scan was given, its `Cookie` among them.
        """

        return {**self.default_headers, **({'Cookie': self._initial_cookie} if self._initial_cookie else {})}

    def use_session(self, given: Dict[str, str]) -> Dict[str, str]:
        """
        Go on in a session the user gives while the scan runs. A header
        replaces the one of the same name, a `Cookie` the whole jar; a
        saved account is left behind, with its other headers and, unless
        a `Cookie` is given, the cookies in use kept.

        Returns:
            All headers the scan sends from now on.
        """

        merged: Dict[str, str] = {}
        held = '; '.join(f'{cookie.name}={cookie.value}' for cookie in self.session_cookies.jar)

        for name, value in [*self.session_headers.items(), *([('Cookie', held)] if held else []), *(self.profile.headers if self.profile is not None else ()), *given.items()]:
            merged = {key: kept for key, kept in merged.items() if key.lower() != name.lower()}
            merged[name] = value

        self._initial_cookie = _header(merged, 'cookie') or ''
        self.default_headers = {name: value for name, value in merged.items() if name.lower() != 'cookie'}
        self._options['headers'] = self.default_headers

        for client in {self.client, self._insecure} - {None}:
            client.headers = self.default_headers

        self.profile = None
        self.with_session = True
        self.auth_streak = 0
        self.sessions += 1

        return merged

    @property
    def profile(self) -> Optional[ProfileValues]:
        return self._profile

    @profile.setter
    def profile(self, value: Optional[ProfileValues]) -> None:
        self._profile = value
        self._seed_cookies = True

    def _signed(self, url: str, headers: Optional[Dict[str, str]]) -> Optional[Dict[str, str]]:
        """Seed once per account, then let the server update the working jar."""
        if self._seed_cookies:
            self._cookie_host = self._cookie_host or urlsplit(url).hostname or ''
            self.session_cookies.seed(self._cookie_host, self._initial_cookie, self.profile)
            self._seed_cookies = False

        if self.profile is None:
            return headers

        replaced = {k.lower() for k, _ in self.profile.headers}
        signed = {k: v for k, v in (headers or {}).items() if k.lower() not in replaced}
        signed.update((k, v) for k, v in self.profile.headers if k.lower() != 'cookie')
        return signed

    async def _session_renewed(self, status: Optional[int]) -> bool:
        """
        Follow whether the session of the scan is refused.

        Returns:
            True when it was, and the scan has a new one to go on with.

        Raises:
            SessionRejected: `SESSION_LIMIT` refusing answers in a row,
                and no new session.
        """

        if not self.with_session or not status:
            return False

        if status not in AUTH_STATUSES:
            self.auth_streak = 0

            return False

        self.auth_streak += 1

        if self.auth_streak >= SESSION_LIMIT:
            if self.refused is not None and await self.refused(f'{self.auth_streak} answers in a row of {status}: the session of this scan is not accepted'):
                self.auth_streak = 0

                return True

            self.stopped = self.stopped or SessionRejected(f'Stopped after {self.auth_streak} answers in a row of {status}: the session in the scan\'s headers is not accepted. Renew it, then re-run the scan.')

            raise self.stopped

        return False

    async def _turn(self) -> None:
        """
        Wait for the scan's pace, then while it is paused.
        """

        if self.pace is not None:
            await self.pace()

        if self.gate is not None:
            await self.gate()

    def _admit(self) -> None:
        """
        Ask the engagement gate before a request.

        Raises:
            TestingRefused: The rules refuse it, or refused an earlier one:
                a scan that goes on without its requests would look clean.
        """

        if self.refusal is None and self.admission is not None:
            self.refusal = self.admission()

        if self.refusal is not None:
            self.stopped = self.stopped or TestingRefused(self.refusal)

            raise self.stopped

    def _still_allowed(self) -> None:
        """
        Refuse to go on once the scan was stopped, or when the scanned
        address itself has left the scope.

        Raises:
            ScanStopped: The scan ended for that reason.
        """

        if self.stopped is None and self.start is not None and not self.policy.allows(self.start):
            self.stopped = TestingRefused(f'{self.policy.refused_name(self.start)} is no longer in the scope')

        if self.stopped is not None:
            raise self.stopped

    def ends_session(self, url: str) -> bool:
        """
        Whether the address would end the session the scan works in; it is
        noted as left alone. Without a session there is nothing to lose.
        """

        if not self.with_session or (address_key(url) not in self.avoid and not signs_out(url)):
            return False

        self.spared.add(urlsplit(url).path or '/')

        return True

    @staticmethod
    def _left_alone(url: str) -> Dict[str, Any]:
        """
        The empty response for an address that was not asked.
        """

        return {
            'url':         url,
            'status_code': 0,
            'headers':     {},
            'body':        '',
            'raw':         '',
            'error':       'left alone: it would end the session of this scan',
            'blocked':     True,
        }

    def _blocked(self, url: str) -> Dict[str, Any]:
        """
        Record a refused host and build the empty response engines expect.

        Args:
            url: Refused URL.

        Returns:
            Response dictionary explaining the refusal.
        """

        host = extract_host(url)
        self.blocked_hosts.add(host)

        if host:
            self.outside_hosts.add(host)

        return {
            'url':         url,
            'status_code': 0,
            'headers':     {},
            'body':        '',
            'raw':         '',
            'error':       'blocked: host is outside this scan',
            'blocked':     True,
        }

    async def request(
        self,
        method:        str,
        url:           str,
        headers:       Optional[Dict[str, str]] = None,
        body:          Optional[str] = None,
        follow:        Optional[bool] = None,
        max_redirects: Optional[int] = None,
    ) -> Dict[str, Any]:
        """
        Send a request if its host is in scope, following redirects safely.

        Args:
            method: HTTP method.
            url: Absolute URL.
            headers: Extra request headers.
            body: Request body.
            follow: Follow redirects for this request (a signature's
                `redirects`); None keeps the scan's setting.
            max_redirects: Most hops for this request, capped at
                MAX_REDIRECTS; None uses the cap.

        Returns:
            Response dictionary. Refused hosts produce an empty response with
            `error` set; a redirect to an out-of-scope host returns the
            redirect response itself without following it.

        Raises:
            TestingRefused: The engagement rules refuse the request.
        """

        self._still_allowed()

        if not self.policy.allows(url):
            return self._blocked(url)

        if self.ends_session(url):
            return self._left_alone(url)

        if await resolved_refusal(self.policy, extract_host(url)):
            return self._blocked(url)

        await self._turn()
        self._still_allowed()

        if not self.policy.allows(url):
            return self._blocked(url)

        self._admit()

        asked, sent_body = url, body
        response = await self._sent(method, url, headers, body)

        following = self.follow if follow is None else follow
        hops = MAX_REDIRECTS if max_redirects is None else max(0, min(max_redirects, MAX_REDIRECTS))

        for _ in range(hops):
            if not following or response.get('status_code') not in REDIRECT_STATUSES:
                return response

            location = _header(response.get('headers', {}), 'location')

            if not location:
                return response

            target = urljoin(response.get('url') or url, location)

            if not _same_port(target, self.start or url):
                self.blocked_hosts.add(extract_host(target))
                self.off_port.add(f'{extract_host(target)}:{_port(target)}')

                return response

            if not self.policy.allows(target) or await resolved_refusal(self.policy, extract_host(target)):
                host = extract_host(target)
                self.blocked_hosts.add(host)

                if host and not _names(host, asked, headers, sent_body):
                    self.outside_hosts.add(host)

                return response

            if self.ends_session(target):
                return response

            if response['status_code'] == 303 or (response['status_code'] in (301, 302) and method.upper() == 'POST'):
                method, body = 'GET', None

            await self._turn()
            self._still_allowed()

            if not self.policy.allows(target):
                return response

            self._admit()

            response = await self._sent(method, target, headers=headers, body=body)

        return response
