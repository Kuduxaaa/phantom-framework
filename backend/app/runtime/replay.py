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
sent; a refused hop ends the exchange with the reason as its error. With
`exact`, the client adds no headers of its own (no User-Agent, Accept or
Accept-Encoding): what the request says is what is sent, plus Host and
Content-Length when they are missing.
"""

from dataclasses import dataclass
from typing import Callable, List, Optional, Tuple

import httpx

from app.core.proxy.capture import BodyBuffer, CapturedExchange, header_pairs
from app.core.repeater.limits import MAX_REDIRECTS
from app.core.tls import UpstreamTLSPolicy, tls_failure_message
from app.core.upstream_proxy import current_upstream
from app.core.upstream_transport import upstream_transport
from app.core.wire_url import as_typed, send_as_typed, split_target


Check = Callable[[str, str], Optional[str]]


class Refused(Exception):
    """
    Raised from the request hook when a redirect hop is not allowed.
    """


@dataclass(frozen=True)
class ReplayCall:
    """
    One request to replay.

    Attributes:
        method: Upper-case method.
        url: Absolute URL.
        headers: Header pairs as recorded.
        wire: Header pairs as bytes, as sent.
        body: Body bytes.
        timeout: Seconds to wait for the response.
        follow_redirects: Follow redirects, each hop checked.
        exact: Send no client default headers.
        check: Why a hop (host, url) is refused, or None to allow it.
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

    exchange = CapturedExchange(
        method          = call.method,
        scheme          = parsed.scheme,
        host            = parsed.host.lower(),
        port            = parsed.port or (443 if parsed.scheme == 'https' else 80),
        path            = path,
        query           = query or None,
        http_version    = 'HTTP/1.1',
        request_headers = call.headers,
        request         = BodyBuffer(body_limit),
        response        = BodyBuffer(body_limit),
    )

    exchange.request.feed(call.body)

    return exchange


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

    async def hook(request: httpx.Request) -> None:
        """
        Check a hop before it is sent.

        Raises:
            Refused: The destination is not allowed.
        """

        reason = call.check(request.url.host, str(request.url)) if call.check else None

        if reason is not None:
            raise Refused(reason)

    verify = policy.context(exchange.host)
    transport = upstream_transport(current_upstream(), verify)

    client_options = {
        'verify':           verify,
        **({'transport': transport} if transport is not None else {}),
        'follow_redirects': call.follow_redirects,
        'max_redirects':    MAX_REDIRECTS,
        'timeout':          call.timeout,
        'trust_env':        False,
        'event_hooks':      {'request': [*([hook] if call.check else []), send_as_typed]},
    }

    try:
        async with httpx.AsyncClient(**client_options) as client:
            if call.exact:
                client.headers.clear()

            async with client.stream(call.method, call.url, headers=call.wire, content=call.body or None, extensions=as_typed(call.url)) as response:
                exchange.status_code = response.status_code
                exchange.response_headers = header_pairs(response.headers.multi_items())

                async for chunk in response.aiter_raw():
                    exchange.response.feed(chunk)

        exchange.finish()

    except Refused as error:
        exchange.finish(str(error))

    except httpx.HTTPError as error:
        exchange.finish(tls_failure_message(error, exchange.host) or f'{error.__class__.__name__}: {error}')

    return exchange
