"""
Passing a plain-path request and its response on unchanged.

aiohttp normalises the URLs it requests and adds headers of its own
(Server, Date, Content-Type) to every response it writes. A proxy used
for testing must do neither, so the target is sent as the client wrote it
and a relayed response carries only the headers the site sent.
"""

from typing import Set

from aiohttp import web
from yarl import URL

from app.core.wire_url import wire_target


OWN_HEADERS = ('Server', 'Date', 'Content-Type')
"""
Headers aiohttp fills in when a response lacks them.
"""


def written_url(url: str) -> URL:
    """
    An upstream URL whose path and query leave as written.

    Args:
        url: Absolute URL.

    Returns:
        The URL, its host encoded for the wire and its target untouched.
    """

    parsed = URL(url)

    return URL(f'{parsed.scheme}://{parsed.raw_authority}{wire_target(url)}', encoded=True)


class RelayedResponse(web.StreamResponse):
    """
    A response written with the site's headers only.
    """

    async def _prepare_headers(self) -> None:
        sent: Set[str] = {name for name in OWN_HEADERS if name in self.headers}

        await super()._prepare_headers()

        for name in OWN_HEADERS:
            if name not in sent:
                self.headers.popall(name, None)

    def interrupted(self) -> None:
        """
        Close the client's connection after a response that stopped midway,
        so a shorter body is never mistaken for the whole one.
        """

        transport = self._req.transport if self._req is not None else None

        if transport is not None:
            transport.close()
