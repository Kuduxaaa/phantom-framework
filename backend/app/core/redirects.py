"""
Following redirects one hop at a time, so a hop that may not be sent does
not cost the answer before it.
"""

from typing import Awaitable, Callable, Optional, Tuple

import httpx

from app.core.exact_http import Refused


Admit = Callable[[str, str], Awaitable[Optional[str]]]

NOT_SENT = '; the request was not sent'

PREFIX = 'Redirect not followed: '


def answered(error: Optional[str]) -> bool:
    """
    Whether a recorded error only tells of a redirect that was not
    followed, so the exchange itself succeeded.
    """

    return bool(error and error.startswith(PREFIX))


def not_followed(url: str, reason: str) -> str:
    """
    What a refused redirect is recorded as, next to the answer that asked
    for it.
    """

    return f'{PREFIX}{url.partition("?")[0]}. {reason.removesuffix(NOT_SENT)}'


async def send_following(client: httpx.AsyncClient, request: httpx.Request, hops: int, admit: Optional[Admit] = None) -> Tuple[httpx.Response, Optional[str]]:
    """
    Send a request and follow its redirects.

    Args:
        client: The client, not following redirects itself.
        request: The first request.
        hops: Most redirects to follow; 0 follows none.
        admit: Why a destination (host, url) may not be reached, or None.
            It is asked once for every request, this one included.

    Returns:
        The open response to read and close, and why its redirect was not
        followed, if it was refused.

    Raises:
        Refused: The first request may not be sent.
        httpx.HTTPError: The exchange failed.
    """

    reason = await admit(request.url.host, str(request.url)) if admit is not None else None

    if reason is not None:
        raise Refused(reason)

    response = await client.send(request, stream=True, follow_redirects=False)

    if hops < 1:
        return response, None

    try:
        for _ in range(hops):
            following = response.next_request

            if following is None:
                return response, None

            reason = await admit(following.url.host, str(following.url)) if admit is not None else None

            if reason is not None:
                return response, not_followed(str(following.url), reason)

            await response.aclose()
            response = await client.send(following, stream=True, follow_redirects=False)

        if response.next_request is None:
            return response, None

        raise httpx.TooManyRedirects(f'Exceeded maximum allowed redirects ({hops}).', request=request)

    except BaseException:
        await response.aclose()

        raise
