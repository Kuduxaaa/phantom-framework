"""A scan's working cookie jar, separate from its saved account."""

from http.cookiejar import Cookie, CookieJar, DefaultCookiePolicy, escape_path
from typing import Callable, Mapping

import httpx

from app.core.sessions.profile import JarCookie, ProfileValues, parse_cookie_header


class _SessionJar(CookieJar):
    """Use one storage key for a domain with or without a leading dot."""

    def set_cookie(self, cookie: Cookie) -> None:
        cookie.domain = cookie.domain.lstrip('.')
        super().set_cookie(cookie)

    def clear(self, domain=None, path=None, name=None) -> None:
        # CookieJar also calls clear for Max-Age=0 and expired Set-Cookie.
        super().clear(domain.lstrip('.') if domain else domain, path, name)


class SessionCookies(httpx.Cookies):
    """Share Set-Cookie updates across the transport's connection pools."""

    def __init__(self) -> None:
        policy = DefaultCookiePolicy(strict_ns_domain=DefaultCookiePolicy.DomainStrictNonDomain)
        super().__init__(_SessionJar(policy))

    def seed(self, host: str, header: str, profile: ProfileValues | None) -> None:
        """Start a session once. A renewed account replaces the previous jar."""
        self.jar.clear()
        if profile:
            header = next((v for k, v in profile.headers if k.lower() == 'cookie'), header)

        for name, value in parse_cookie_header(header):
            self._store(JarCookie(name, value, host, host_only=True))
        if profile:
            for cookie in profile.cookies:
                self._store(cookie)

    def _store(self, saved: JarCookie) -> None:
        domain = saved.domain.lower().lstrip('.')
        if not domain:
            return
        if ':' in domain and not domain.startswith('['):
            domain = f'[{domain}]'
        # Match CookieJar's effective request host for single-label names.
        if '.' not in domain:
            domain = f'{domain}.local'
        self.jar.set_cookie(Cookie(
            version=0, name=saved.name, value=saved.value, port=None, port_specified=False,
            domain=domain, domain_specified=not saved.host_only, domain_initial_dot=False,
            path=escape_path(saved.path or '/'), path_specified=True, secure=False,
            expires=None, discard=True, comment=None, comment_url=None, rest={},
        ))

    def for_request(self, headers: Mapping[str, str]) -> Callable[[httpx.Request], httpx.Request]:
        """Apply the original jar's host-only policy after HTTPX builds the request.

        HTTPX copies cookies into a fresh, permissive jar when merging client
        and request settings. Use the live jar and preserve unrelated cookies
        supplied just for this request without persisting them.
        """
        explicit = next((v for k, v in headers.items() if k.lower() == 'cookie'), '')

        def apply(request: httpx.Request) -> httpx.Request:
            request.headers.pop('cookie', None)
            self.set_cookie_header(request)
            if explicit:
                current = request.headers.get('cookie', '')
                names = {name for name, _ in parse_cookie_header(current)}
                extra = [f'{k}={v}' for k, v in parse_cookie_header(explicit) if k not in names]
                if current:
                    extra.append(current)
                request.headers['Cookie'] = '; '.join(extra)
            return request

        return apply
