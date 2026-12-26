"""
HTTP client used by the scanner, crawler and signature engine.

Responses are streamed and read only up to `max_body` bytes, so a target
serving a huge file cannot exhaust memory during a scan. System proxy
settings are ignored: scan traffic goes straight to the target unless a
proxy is passed explicitly, so it never loops back into Phantom's own
intercepting proxy.

Upstream certificates are verified under an `UpstreamTLSPolicy` (verify
everything by default). httpx fixes certificate checking per client, so
one pooled client verifies and a second one, created only when a host has
an exception, does not. A verification failure is returned with the
shared failure message and remembered per host in `tls_failures`.
"""

import re
import ssl

from typing import Any, Dict, Optional

import httpx

from app.core.sessions.cookies import SessionCookies
from app.core.tls import DEFAULT_POLICY, UpstreamTLSPolicy, insecure_context, scheme_mismatch_message, tls_failure_message
from app.core.upstream_proxy import current_upstream
from app.core.upstream_transport import upstream_transport
from app.core.wire_url import as_typed, send_as_typed


DEFAULT_MAX_BODY = 5 * 1024 * 1024

CHARSET = re.compile(r'charset=["\']?([\w.:-]+)', re.IGNORECASE)


def decode_body(content: bytes, content_type: Optional[str]) -> str:
    """
    Decode a response body to text.

    A charset named in the Content-Type header is honoured. When none is
    named, UTF-8 is tried before Latin-1, so a page that is UTF-8 but does
    not declare it is read correctly rather than mangled by a guessed
    legacy codec (an ellipsis stays a single character, not `â€¦`). A body
    that does not decode under the declared charset falls back the same way.
    """

    match = CHARSET.search(content_type or '')

    if match:
        try:
            return content.decode(match.group(1))

        except (LookupError, UnicodeDecodeError):
            pass

    try:
        return content.decode('utf-8')

    except UnicodeDecodeError:
        return content.decode('latin-1')


class HTTPClient:
    """
    Thin async wrapper around httpx returning plain response dictionaries.

    Attributes:
        timeout: Request timeout in seconds.
        follow_redirects: Whether httpx follows redirects itself.
        max_body: Maximum number of response body bytes read.
        tls: Upstream TLS policy.
        tls_failures: Verification failure message per host.
    """

    def __init__(
        self,
        timeout:          int = 30,
        follow_redirects: bool = False,
        proxy:            Optional[str] = None,
        headers:          Optional[Dict[str, str]] = None,
        max_body:         int = DEFAULT_MAX_BODY,
        tls:              UpstreamTLSPolicy = DEFAULT_POLICY,
        session_cookies:  Optional[SessionCookies] = None,
    ):
        self.timeout = timeout
        self.follow_redirects = follow_redirects
        self.max_body = max_body
        self.tls = tls
        self.session_cookies = session_cookies
        self.tls_failures: Dict[str, str] = {}

        self._options: Dict[str, Any] = {
            'timeout':          timeout,
            'follow_redirects': follow_redirects,
            'proxy':            proxy,
            'trust_env':        False,
            'headers':          headers or {},
            'cookies':          session_cookies.jar if session_cookies is not None else None,
            'limits':           httpx.Limits(max_connections=100, max_keepalive_connections=20),
            'event_hooks':      {'request': [send_as_typed]},
        }

        self._insecure: Optional[httpx.AsyncClient] = None

        self._upstream = None if proxy else current_upstream()

        if tls.allow_insecure:
            self.client = self._insecure = self._insecure_client()

        else:
            self.client = self._make(tls.verifying_context())

    def _insecure_client(self) -> httpx.AsyncClient:
        """
        Client that does not verify certificates.

        Returns:
            New httpx client sharing the other options.
        """

        return self._make(insecure_context())

    def _make(self, verify: ssl.SSLContext) -> httpx.AsyncClient:
        """
        A client with the shared options, sent through the upstream proxy
        when one is set (and no explicit `proxy` was given).
        """

        transport = upstream_transport(self._upstream, verify, self._options['limits'])

        return httpx.AsyncClient(verify=verify, **self._options, **({'transport': transport} if transport is not None else {}))

    def _client_for(self, url: str) -> httpx.AsyncClient:
        """
        Client matching the policy for a URL's host.

        Args:
            url: Absolute URL.

        Returns:
            The verifying client, or the insecure one for a host with an
            exception.
        """

        try:
            host = httpx.URL(url).host

        except (httpx.InvalidURL, TypeError):
            return self.client

        if self.tls.verifies(host):
            return self.client

        if self._insecure is None:
            self._insecure = self._insecure_client()

        return self._insecure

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
        Execute an HTTP request.

        Args:
            method: HTTP method.
            url: Absolute URL.
            headers: Extra request headers.
            body: Request body.
            follow: Follow redirects for this request; None keeps the
                client's setting. Scans use the scope-checking subclass,
                which follows each hop itself.
            max_redirects: Hop limit; this unchecked client keeps httpx's
                own limit, the scope-checking subclass applies it.

        Returns:
            Response dictionary with url, status_code, headers, body, raw,
            elapsed, `truncated` and `sent_headers` (what went out, with the
            client's own); on failure status_code is 0 and `error`
            describes the problem (`tls_error` is True for a certificate
            verification failure).
        """

        try:
            options = {} if follow is None else {'follow_redirects': follow}
            if self.session_cookies is not None:
                options['auth'] = self.session_cookies.for_request(headers or {})

            async with self._client_for(url).stream(method, url, headers=headers, content=body, extensions=as_typed(url), **options) as response:
                chunks = []
                size = 0
                truncated = False

                async for chunk in response.aiter_bytes():
                    room = self.max_body - size

                    if len(chunk) >= room:
                        chunks.append(chunk[:room])
                        truncated = True
                        break

                    chunks.append(chunk)
                    size += len(chunk)

                content = b''.join(chunks)

                return {
                    'url':         str(response.url),
                    'status_code': response.status_code,
                    'headers':     dict(response.headers),
                    'set_cookies': response.headers.get_list('set-cookie'),
                    'body':        decode_body(content, response.headers.get('content-type')),
                    'raw':         content.decode('utf-8', errors='ignore'),
                    'elapsed':     response.elapsed.total_seconds() if hasattr(response, '_elapsed') else 0.0,
                    'truncated':   truncated,
                    'sent_headers': [(name.decode('latin-1'), value.decode('latin-1')) for name, value in response.request.headers.raw],
                }

        except Exception as error:
            return self._failure(url, error)

    def _failure(self, url: str, error: Exception) -> Dict[str, Any]:
        """
        Response dictionary for a failed request.

        Args:
            url: Requested URL.
            error: Exception raised by httpx.

        Returns:
            Empty response with `error` set.
        """

        try:
            host = httpx.URL(url).host

        except (httpx.InvalidURL, TypeError):
            host = url

        failure = tls_failure_message(error, host) or scheme_mismatch_message(error, host)

        if failure is not None:
            self.tls_failures.setdefault(host, failure)

        return {
            'url':         url,
            'status_code': 0,
            'headers':     {},
            'body':        '',
            'raw':         '',
            'error':       failure or str(error),
            'tls_error':   failure is not None,
        }

    async def close(self) -> None:
        """
        Close the underlying connection pools.
        """

        await self.client.aclose()

        if self._insecure is not None and self._insecure is not self.client:
            await self._insecure.aclose()
