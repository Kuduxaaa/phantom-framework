"""
Out-of-band callback tools (`docs/guides/oob.md`): a URL that shows
whether a target's server calls out, for blind findings.

The address callbacks arrive at is the user's setting. Nothing is sent by
these tools; putting the URL in a request is a send like any other. What
reached a URL was written by whoever called it and is redacted by the MCP
policy.
"""

from typing import Annotated, Any, Dict

from pydantic import Field

from app.core.agents.permissions import Action, Resource
from app.core.exceptions import NotFoundError, ServiceUnavailableError
from app.core.oob import NO_ADDRESS
from app.core.redaction import redact_data
from app.mcp.toolkit import Toolkit


def register(toolkit: Toolkit) -> None:
    """
    Register the callback tools.
    """

    @toolkit.tool('callback_create', requires=(Resource.TESTING, Action.CREATE))
    async def callback_create(
        label: Annotated[str, Field(max_length=120, description='What it tests, such as "ssrf in /fetch url".')] = '',
    ) -> Dict[str, Any]:
        """
        A URL that records every HTTP request it receives. Put it where a server may fetch it
        (a URL parameter, a webhook, an XML entity) to find blind SSRF, XXE or injection, send
        the request, then read callback_get. Use a new one for each place you test.

        Returns:
            {token, url, label}.
        """

        store = toolkit.container.oob

        if not store.available:
            raise ServiceUnavailableError(NO_ADDRESS)

        token = store.mint(label)

        return {'token': token, 'url': store.url(token), 'label': label}

    @toolkit.tool('callback_get', requires=(Resource.TESTING, Action.READ), read_only=True)
    async def callback_get(
        token: Annotated[str, Field(pattern=r'^[0-9a-f]{8,64}$', description='From callback_create.')],
        wait:  Annotated[float, Field(ge=0, le=20, description='Seconds to wait for the first request.')] = 5,
    ) -> Dict[str, Any]:
        """
        The requests that reached a callback URL. One from the target's server proves it made
        the request; check remote and the user agent, since your own browser can call it too.

        Returns:
            {called, requests: [{method, path, headers, body, remote}]}.
        """

        store = toolkit.container.oob

        if not store.known(token):
            raise NotFoundError('Callback URL', token)

        disclosure = await toolkit.disclosure()
        found = [
            {'method': item.method, 'path': item.path, 'headers': [list(pair) for pair in item.headers], 'body': item.body, 'remote': item.remote}
            for item in await store.wait(token, wait)
        ]

        return {'called': bool(found), 'requests': found if disclosure.reveal else redact_data(found), **disclosure.marker}
