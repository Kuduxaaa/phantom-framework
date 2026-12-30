"""
Calling Slack and Linear.

Every request goes through the egress guard, to one fixed address per
service. The address of Slack's WebSocket comes in an answer, so its host
is checked again before it is opened.
"""

import asyncio
import json
import socket

from contextlib import asynccontextmanager
from dataclasses import dataclass
from typing import Any, AsyncIterator, Dict, List, Mapping, Optional
from urllib.parse import urlsplit

import aiohttp
import httpx

from aiohttp.abc import AbstractResolver, ResolveResult

from app.agents.providers.transport import guarded_client, system_resolve
from app.core.agents.egress import EgressRule, check_address, check_url
from app.core.exceptions import EgressRefusedError, ProviderFailedError
from app.core.integrations import linear


TIMEOUT_SECONDS = 15.0

MAX_WAIT = 30.0

MAX_PAGES = 10

MAX_MESSAGE = 1024 * 1024

HEARTBEAT = 30.0

BASES = {'slack': 'https://slack.com', 'linear': 'https://api.linear.app'}

SLACK_SOCKETS = '.slack.com'

SLACK_CAUSES = {
    'invalid_auth':      'Slack refused the token',
    'not_authed':        'Slack refused the token',
    'account_inactive':  'The Slack app was removed from the workspace',
    'token_revoked':     'The Slack token was revoked',
    'token_expired':     'The Slack token has expired',
    'missing_scope':     'The Slack app lacks a permission',
    'not_allowed_token_type': 'This is the wrong kind of Slack token',
    'not_in_channel':    'The Slack app is not in the channel; invite it there',
    'channel_not_found': 'The Slack app does not see the channel; invite it there',
}


PROBLEMS = {'auth': 'token_rejected', 'missing_scope': 'missing_scope', 'unavailable': 'network', 'rate_limit': 'rate_limited'}


def problem(error: ProviderFailedError) -> str:
    """
    What kind of failure it was, for a program.
    """

    return PROBLEMS.get(error.code, 'other')


def slack_code(cause: str) -> str:
    """
    The error code of what Slack answered.
    """

    if cause == 'missing_scope':
        return 'missing_scope'

    if cause in ('ratelimited', 'rate_limited'):
        return 'rate_limit'

    return 'auth' if cause == 'account_inactive' or 'auth' in cause or 'token' in cause else 'bad_request'


@dataclass(frozen=True)
class Endpoint:
    """
    Where a service is reached.

    Attributes:
        base: Its address.
        rule: The egress rule.
        sockets: The ending the host of a WebSocket must have, None where a
            test runs the service on this machine.
    """

    base:    str
    rule:    EgressRule
    sockets: Optional[str] = None


def endpoint(kind: str, refused_ports) -> Endpoint:
    """
    The public address of a service.
    """

    return Endpoint(BASES[kind], EgressRule('remote', refused_ports=refused_ports), SLACK_SOCKETS)


class GuardedResolver(AbstractResolver):
    """
    Resolves only to addresses the rule allows.
    """

    def __init__(self, rule: EgressRule):
        self.rule = rule

    async def resolve(self, host: str, port: int = 0, family: socket.AddressFamily = socket.AF_INET) -> List[ResolveResult]:
        addresses = await system_resolve(host, port)

        for address in addresses:
            check_address(address, port, self.rule)

        return [
            ResolveResult(hostname=host, host=address, port=port, family=socket.AF_INET6 if ':' in address else socket.AF_INET, proto=0, flags=socket.AI_NUMERICHOST)
            for address in addresses
        ]

    async def close(self) -> None:
        return None


class Client:
    """
    Requests to one service.
    """

    name = ''

    def __init__(self, place: Endpoint):
        self.place = place

    async def post(self, path: str, headers: Mapping[str, str], again: bool = True, **body: Any) -> httpx.Response:
        """
        One request; when the service asks to slow down for a moment, one
        more after it. Nothing was carried out in that case.

        Raises:
            ProviderFailedError: Unreachable, refused or slowed down.
        """

        try:
            async with guarded_client(self.place.base, self.place.rule, TIMEOUT_SECONDS) as client:
                response = await client.post(f'{self.place.base}{path}', headers=dict(headers), **body)

        except EgressRefusedError as error:
            raise ProviderFailedError(f'{self.name}: {error.message}', code='bad_request') from error

        except httpx.HTTPError as error:
            raise ProviderFailedError(f'{self.name} could not be reached: {type(error).__name__}', code='unavailable') from error

        if response.status_code == 429:
            wait = response.headers.get('retry-after', '')
            seconds = float(wait) if wait.isdigit() else 1.0

            if again and seconds <= MAX_WAIT:
                await asyncio.sleep(seconds)

                return await self.post(path, headers, again=False, **body)

            raise ProviderFailedError(f'{self.name} asks Phantom to slow down', code='rate_limit')

        if response.status_code in (401, 403):
            raise ProviderFailedError(f'{self.name} refused the token ({response.status_code})', code='auth')

        return response

    def answer(self, response: httpx.Response) -> Dict[str, Any]:
        """
        The JSON object a request was answered with.
        """

        try:
            data = response.json()

        except ValueError:
            data = None

        if not isinstance(data, dict):
            raise ProviderFailedError(f'{self.name} answered {response.status_code} without the expected JSON', code='unavailable')

        return data


class SlackClient(Client):
    """
    The Slack methods Phantom uses.
    """

    name = 'Slack'

    async def call(self, method: str, token: str, **arguments: Any) -> Dict[str, Any]:
        """
        One Web API method.

        Raises:
            ProviderFailedError: Slack did not carry it out.
        """

        form = {key: json.dumps(value) if isinstance(value, (list, bool)) else str(value) for key, value in arguments.items() if value is not None}
        data = self.answer(await self.post(f'/api/{method}', {'Authorization': f'Bearer {token}'}, data=form))

        if data.get('ok') is not True:
            cause = str(data.get('error') or 'unknown_error')[:60]
            needed = f' ({str(data["needed"])[:80]})' if cause == 'missing_scope' and data.get('needed') else ''

            raise ProviderFailedError(f'{SLACK_CAUSES.get(cause, f"Slack answered {cause} to {method}")}{needed}', code=slack_code(cause))

        return data

    async def channels(self, token: str) -> List[Dict[str, Any]]:
        """
        The channels the app can see, archived ones left out.
        """

        found: List[Dict[str, Any]] = []
        cursor = None

        for _ in range(MAX_PAGES):
            data = await self.call('conversations.list', token, types='public_channel,private_channel', exclude_archived=True, limit=200, cursor=cursor)
            found += [item for item in data.get('channels') or [] if isinstance(item, dict) and item.get('id')]
            cursor = linear.record(data.get('response_metadata')).get('next_cursor')

            if not cursor:
                break

        return found

    async def socket_url(self, app_token: str) -> str:
        """
        The address of a new Socket Mode connection.

        Raises:
            ProviderFailedError: Slack gave none, or one that is not its own.
        """

        url = str((await self.call('apps.connections.open', app_token)).get('url') or '')
        parts = urlsplit(url)

        if self.place.sockets is not None and (parts.scheme != 'wss' or not (parts.hostname or '').endswith(self.place.sockets)):
            raise ProviderFailedError('Slack answered with an address that is not its own', code='bad_request')

        return url

    @asynccontextmanager
    async def listen(self, app_token: str) -> AsyncIterator[aiohttp.ClientWebSocketResponse]:
        """
        An open Socket Mode connection.
        """

        url = await self.socket_url(app_token)

        try:
            check_url(url.replace('ws', 'http', 1), self.place.rule)

            connector = aiohttp.TCPConnector(resolver=GuardedResolver(self.place.rule), use_dns_cache=False)

            async with aiohttp.ClientSession(connector=connector, trust_env=False) as http:
                async with http.ws_connect(url, heartbeat=HEARTBEAT, max_msg_size=MAX_MESSAGE) as opened:
                    yield opened

        except EgressRefusedError as error:
            raise ProviderFailedError(f'Slack: {error.message}', code='bad_request') from error

        except (aiohttp.ClientError, OSError, asyncio.TimeoutError) as error:
            raise ProviderFailedError(f'The connection to Slack broke: {type(error).__name__}', code='unavailable') from error


class LinearClient(Client):
    """
    Linear's GraphQL API.
    """

    name = 'Linear'

    async def call(self, token: str, query: str, **variables: Any) -> Dict[str, Any]:
        """
        One GraphQL request.

        Raises:
            ProviderFailedError: Linear did not carry it out.
        """

        response = await self.post('/graphql', {'Authorization': linear.authorization(token)}, json={'query': query, 'variables': variables})
        body = self.answer(response)
        errors = body.get('errors')

        if errors or not isinstance(body.get('data'), dict):
            first = linear.record(errors[0]) if isinstance(errors, list) and errors else {}
            extensions = linear.record(first.get('extensions'))
            code = str(extensions.get('code') or '')

            if code == 'AUTHENTICATION_ERROR':
                raise ProviderFailedError('Linear refused the key', code='auth')

            if code == 'FORBIDDEN':
                raise ProviderFailedError('The Linear key lacks a permission', code='missing_scope')

            if code == 'RATELIMITED':
                raise ProviderFailedError('Linear asks Phantom to slow down', code='rate_limit')

            raise ProviderFailedError(f'Linear answered: {str(extensions.get("userPresentableMessage") or first.get("message") or response.status_code)[:200]}', code='bad_request')

        return body['data']

    async def pages(self, token: str, query: str, field: str, **variables: Any) -> List[Dict[str, Any]]:
        """
        Every item of a paged field.
        """

        found: List[Dict[str, Any]] = []
        after = None

        for _ in range(MAX_PAGES):
            page = linear.record((await self.call(token, query, after=after, **variables)).get(field))
            found += [item for item in page.get('nodes') or [] if isinstance(item, dict)]
            info = linear.record(page.get('pageInfo'))
            after = info.get('endCursor')

            if not info.get('hasNextPage') or not after:
                break

        return found
