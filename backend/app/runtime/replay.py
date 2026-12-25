"""
Sending one replayed request: the exchange shared by `/replay` and the
Repeater (`docs/guides/repeater.md`).

The upstream certificate is checked under the saved upstream TLS policy
(`proxy.tls`); a verification failure is recorded with the same message
the proxy uses. Network failures are recorded on the exchange (`error`)
rather than raised, exactly like captured traffic.

The response is read with `aiter_raw()`, so the stored body is the wire
representation (transfer framing removed, content codings kept) and
agrees with the stored Content-Encoding header, like a flow captured by
the proxy. The whole response is read so the recorded size is exact;
only the first `body_limit` bytes are kept.

The path and query leave as they are written, dot segments included
(`app/core/wire_url.py`).

With `follow_redirects`, every hop goes through `check` before it is
sent; a refused hop is not followed: the redirect that asked for it is
kept as the answer, with the reason as its error. With
`exact`, the request is written as it is (`app/core/exact_http.py`):
method, target, version, header order and framing, right or wrong, over
HTTP/2 when that is the version. Only a
missing Host is added, and not to an HTTP/1.0 request.
"""

from dataclasses import dataclass
from typing import Callable, List, Optional, Tuple

import h11
import httpx

from app.core.exact_errors import ExactError
from app.core.exact_http import Exchanger, ExactRequest, Refused
from app.core.network_errors import network_failure
from app.core.proxy.capture import BodyBuffer, CapturedExchange
from app.core.redirects import not_followed, send_following
from app.core.repeater.limits import MAX_REDIRECTS
from app.core.tls import UpstreamTLSPolicy, scheme_mismatch_message, tls_failure_message
from app.core.upstream_proxy import current_upstream
from app.core.upstream_transport import upstream_transport
from app.core.wire_url import as_typed, raw_pairs, send_as_typed, sendable, split_target, wire_target


Check = Callable[[str, str], Optional[str]]


@dataclass(frozen=True)
class ReplayCall:
    """
    One request to replay.

    Attributes:
        method: Method, as written when `exact`.
        url: Absolute URL.
        headers: Header pairs as recorded.
        wire: Header pairs as bytes, as sent.
        body: Body bytes.
        timeout: Seconds to wait for the response.
        follow_redirects: Follow redirects, each hop checked.
        exact: Write the request as it is, nothing added or corrected.
        check: Why a hop (host, url) is refused, or None to allow it.
        target: Request target as written; None takes it from the URL.
        version: Protocol version, sent as written when `exact`.
    """

    method:           str
    url:              str
    headers:          List[Tuple[str, str]]
    wire:             List[Tuple[bytes, bytes]]
    body:             bytes
    timeout:          int
    follow_redirects: bool = False
    exact:            bool = False
    check:            Optional[Check] = None
    target:           Optional[str] = None
    version:          str = 'HTTP/1.1'


def start_exchange(call: ReplayCall, parsed: httpx.URL, body_limit: int) -> CapturedExchange:
    """
    The exchange that records a replay, with its request filled in.

    Args:
        call: The request.
        parsed: Its URL, parsed.
        body_limit: Bytes kept per body.

    Returns:
        CapturedExchange, its timer started.
    """

    path, query = split_target(call.url)

    if call.target is not None:
        path, _, query = sendable(call.target).partition('?')

    exchange = CapturedExchange(
        method          = call.method,
        scheme          = parsed.scheme,
        host            = parsed.host.lower(),
        port            = parsed.port or (443 if parsed.scheme == 'https' else 80),
        path            = path,
        query           = query or None,
        http_version    = call.version[:16],
        request_headers = with_host(call, parsed) if call.exact else call.headers,
        request         = BodyBuffer(body_limit),
        response        = BodyBuffer(body_limit),
    )

    exchange.request.feed(call.body)

    return exchange


def with_host(call: ReplayCall, parsed: httpx.URL) -> List[Tuple[str, str]]:
    """
    An exact call's headers, with a Host when it names none. HTTP/1.0 has
    no such rule, so there it stays missing.
    """

    if call.version == 'HTTP/1.0' or any(name.strip().lower() == 'host' for name, _ in call.headers):
        return call.headers

    return [('Host', parsed.netloc.decode('ascii')), *call.headers]


async def perform_exact(call: ReplayCall, exchange: CapturedExchange, policy: UpstreamTLSPolicy) -> CapturedExchange:
    """
    Send an `exact` call and read its response into the exchange.
    """

    async def check(host: str, url: str) -> Optional[str]:
        return call.check(host, url) if call.check else None

    def head(status: int, headers: List[Tuple[str, str]]) -> None:
        exchange.status_code = status
        exchange.response_headers = headers

    refused: List[str] = []
    exchanger = Exchanger(
        policy.context, call.timeout, head, exchange.response.feed, check, MAX_REDIRECTS if call.follow_redirects else 0,
        lambda url, reason: refused.append(not_followed(url, reason)),
    )

    request = ExactRequest(
        method  = call.method,
        url     = call.url,
        target  = sendable(call.target) if call.target is not None else wire_target(call.url),
        version = call.version,
        headers = [(name.encode('utf-8'), value.encode('utf-8')) for name, value in exchange.request_headers],
        body    = call.body,
    )

    try:
        await exchanger.send(request)

        return exchange.finish(refused[0] if refused else None)

    except Refused as error:
        return exchange.finish(str(error))

    except (ExactError, OSError) as error:
        return exchange.finish(tls_failure_message(error, exchange.host) or scheme_mismatch_message(error, exchange.host) or network_failure(error, call.timeout))


async def perform(call: ReplayCall, exchange: CapturedExchange, policy: UpstreamTLSPolicy) -> CapturedExchange:
    """
    Send a request and read its response into the exchange.

    Args:
        call: The request.
        exchange: Exchange from `start_exchange`.
        policy: Upstream TLS policy.

    Returns:
        The finished exchange; failures are in `error`, never raised.
        Cancellation propagates.
    """

    if call.exact:
        return await perform_exact(call, exchange, policy)

    async def admit(host: str, url: str) -> Optional[str]:
        return call.check(host, url) if call.check else None

    verify = policy.context(exchange.host)
    transport = upstream_transport(current_upstream(), verify)

    client_options = {
        'verify':      verify,
        **({'transport': transport} if transport is not None else {}),
        'timeout':     call.timeout,
        'trust_env':   False,
        'event_hooks': {'request': [send_as_typed]},
    }

    try:
        async with httpx.AsyncClient(**client_options) as client:
            request = client.build_request(call.method, call.url, headers=call.wire, content=call.body or None, extensions=as_typed(call.url))
            response, refused = await send_following(client, request, MAX_REDIRECTS if call.follow_redirects else 0, admit)

            try:
                exchange.status_code = response.status_code
                exchange.response_headers = raw_pairs(response.headers)

                async for chunk in response.aiter_raw():
                    exchange.response.feed(chunk)

            finally:
                await response.aclose()

        exchange.finish(refused)

    except Refused as error:
        exchange.finish(str(error))

    except (httpx.HTTPError, httpx.InvalidURL, h11.ProtocolError) as error:
        exchange.finish(tls_failure_message(error, exchange.host) or scheme_mismatch_message(error, exchange.host) or network_failure(error, call.timeout))

    return exchange
