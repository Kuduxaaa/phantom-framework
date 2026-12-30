"""
Public reference pages and web search for the agent
(`docs/agents/model-providers.md`, "Working tools").

This is for reading about something (an advisory, a manual), never for
testing: a host that belongs to the user's targets is refused here, so the
engagement rules of the tools that do send to targets cannot be passed by.
Requests leave through the egress guard: https, public addresses only,
checked again on every redirect. An address or a query holding a credential
is refused, and nothing is asked while the emergency stop is on.
"""

import asyncio

from dataclasses import replace
from typing import Any, Dict, FrozenSet, List, Optional
from urllib.parse import urljoin, urlsplit

import httpx

from app.agents.providers.transport import guarded_client
from app.config import Settings
from app.core.agents.context import require
from app.core.agents.egress import EgressRule, check_url, classify, literal_address
from app.core.agents.permissions import Action, Resource
from app.core.events import EventBus
from app.core.exceptions import EgressRefusedError, InvalidValueError, ScopeViolationError, ServiceUnavailableError
from app.core.redaction import redact_text
from app.core.scope_resolve import resolved_refusal
from app.core.web_page import page_text
from app.repositories.reach import own_policy
from app.runtime.safety import SafetyRuntime, refuse_if_halted
from app.services.base import BaseService
from app.services.workspace_service import WorkspaceService


SECONDS = 30.0

MAX_BYTES = 3 * 1024 * 1024

MAX_REDIRECTS = 5

PART = 10_000

TAVILY = 'https://api.tavily.com'

HEADERS = {'User-Agent': 'Mozilla/5.0 (compatible; reference reader)', 'Accept': 'text/html,application/xhtml+xml,text/*;q=0.9,application/json;q=0.8', 'Accept-Language': 'en'}

READABLE = ('text/', 'application/json', 'application/xml', 'application/xhtml+xml', 'application/javascript')


def can_search(settings: Settings) -> bool:
    """
    Whether the user set up a search service.
    """

    return bool(settings.SEARCH_URL or settings.SEARCH_KEY)


def text_field(row: Dict[str, Any], name: str, limit: int) -> str:
    return ' '.join(str(row.get(name) or '').split())[:limit]


class WebService(BaseService):
    """
    Reads public pages and asks the user's search service.
    """

    def __init__(self, session, bus: EventBus, settings: Settings, safety: Optional[SafetyRuntime] = None, own_ports: FrozenSet[int] = frozenset()):
        super().__init__(session, bus)

        self.settings = settings
        self.safety = safety
        self.own_ports = own_ports

    def admit(self, value: str, field: str) -> None:
        """
        What holds for everything sent from here.
        """

        require(Resource.TESTING, Action.EXECUTE)
        refuse_if_halted(self.safety, 'Reading the web')

        if redact_text(value) != value:
            raise InvalidValueError('It holds a credential, which must not leave Phantom', details={'field': field})

    async def check(self, url: str, rule: EgressRule) -> str:
        """
        Whether a page may be read; asked for every hop.

        Raises:
            InvalidValueError: Not an https address.
            ScopeViolationError: The host is a target, or excluded.
            EgressRefusedError: Not a public address.
        """

        try:
            host = check_url(url, rule).host

        except EgressRefusedError as error:
            raise EgressRefusedError('Only public https pages can be read', details=error.details) from None

        workspace = await WorkspaceService(self.session, self.bus).get()
        own = await own_policy(self.session, workspace)

        if own.covers_host(host):
            raise ScopeViolationError(f'{host} (it is one of the targets: use the functions that send requests to targets)', workspace.name)

        if workspace.scope_enabled:
            rest = replace(own, include=(f'[{host}]' if ':' in host else host,), include_urls=())

            if not rest.allows(url) or await resolved_refusal(own, host):
                raise ScopeViolationError(f'{host} (the scope excludes it)', workspace.name)

        return host

    async def fetch(self, url: str, offset: int = 0) -> Dict[str, Any]:
        """
        The text of one public page, in parts.

        Raises:
            InvalidValueError: The page is not text, or the address holds a
                credential.
            ScopeViolationError: The host is a target, or excluded.
            EgressRefusedError: Not a public https address.
            ServiceUnavailableError: The page did not answer.
        """

        url = url.strip()
        self.admit(url, 'url')

        rule = EgressRule('remote', refused_ports=self.own_ports)

        try:
            async with asyncio.timeout(SECONDS):
                for _hop in range(MAX_REDIRECTS + 1):
                    await self.check(url, rule)

                    async with guarded_client(url, rule, SECONDS) as client, client.stream('GET', url, headers=HEADERS) as response:
                        target = response.headers.get('location')

                        if response.status_code not in (301, 302, 303, 307, 308) or not target:
                            return await self.read(url, response, offset)

                        url = urljoin(url, target)

        except TimeoutError:
            raise ServiceUnavailableError('The page took too long to answer') from None

        except EgressRefusedError as error:
            raise EgressRefusedError('Only public https pages can be read', details=error.details) from None

        except (httpx.HTTPError, httpx.InvalidURL, ValueError) as error:
            raise ServiceUnavailableError(f'The page could not be read: {type(error).__name__}') from error

        raise ServiceUnavailableError('The page redirects too many times')

    @staticmethod
    async def read(url: str, response: httpx.Response, offset: int) -> Dict[str, Any]:
        kind = response.headers.get('content-type', 'text/plain').partition(';')[0].strip().lower()

        if not kind.startswith(READABLE) and not kind.endswith(('+json', '+xml')):
            raise InvalidValueError(f'The address answers with {kind}, not with text', details={'field': 'url'})

        body = bytearray()

        async for chunk in response.aiter_bytes():
            body += chunk

            if len(body) >= MAX_BYTES:
                break

        try:
            text = bytes(body[:MAX_BYTES]).decode(response.charset_encoding or 'utf-8', 'replace')

        except LookupError:
            text = bytes(body[:MAX_BYTES]).decode('utf-8', 'replace')

        title = ''

        if 'html' in kind:
            title, text = await asyncio.to_thread(page_text, text, url)

        return {
            'url':       url,
            'status':    response.status_code,
            'title':     title[:300],
            'text':      text[offset:offset + PART],
            'offset':    offset,
            'length':    len(text),
            'truncated': offset + PART < len(text) or len(body) >= MAX_BYTES,
        }

    async def search(self, query: str, limit: int = 8) -> Dict[str, Any]:
        """
        Search the web with the service the user set up.

        Raises:
            InvalidValueError: The query holds a credential.
            ServiceUnavailableError: No service is set up, or it failed.
        """

        self.admit(query, 'query')

        if not can_search(self.settings):
            raise ServiceUnavailableError('No search service is set up: set PHANTOM_SEARCH_URL (a SearXNG server) or PHANTOM_SEARCH_KEY (Tavily)')

        try:
            async with asyncio.timeout(SECONDS):
                rows = await (self.searxng(query) if self.settings.SEARCH_URL else self.tavily(query, limit))

        except TimeoutError:
            raise ServiceUnavailableError('The search service took too long to answer') from None

        except (httpx.HTTPError, httpx.InvalidURL, ValueError) as error:
            raise ServiceUnavailableError(f'The search service did not answer as expected: {type(error).__name__}') from error

        found = [
            {'title': text_field(row, 'title', 200), 'url': str(row['url']), 'text': text_field(row, 'content', 500)}
            for row in rows if isinstance(row, dict) and str(row.get('url') or '').startswith(('http://', 'https://'))
        ]

        return {'query': query, 'results': found[:limit]}

    async def searxng(self, query: str) -> List[Any]:
        base = self.settings.SEARCH_URL.rstrip('/')
        parts = urlsplit(base)
        host = (parts.hostname or '').lower()
        literal = literal_address(host)
        local = parts.scheme == 'http' or host == 'localhost' or (literal is not None and classify(literal) != 'public')
        rule = EgressRule('local', host, parts.port or (443 if parts.scheme == 'https' else 80), self.own_ports) if local else EgressRule('remote', refused_ports=self.own_ports)

        async with guarded_client(base, rule, SECONDS) as client:
            return self.rows(await client.get(f'{base}/search', params={'q': query, 'format': 'json'}))

    async def tavily(self, query: str, limit: int) -> List[Any]:
        async with guarded_client(TAVILY, EgressRule('remote'), SECONDS) as client:
            headers = {'Authorization': f'Bearer {self.settings.SEARCH_KEY.get_secret_value()}'}

            return self.rows(await client.post(f'{TAVILY}/search', headers=headers, json={'query': query, 'max_results': limit}))

    @staticmethod
    def rows(response: httpx.Response) -> List[Any]:
        """
        The results of an answer.
        """

        if response.status_code in (401, 403):
            raise ServiceUnavailableError(f'The search service refused the request ({response.status_code}): check the key, or that the SearXNG server allows the json format')

        response.raise_for_status()
        answer = response.json()
        rows = answer.get('results') if isinstance(answer, dict) else None

        return rows if isinstance(rows, list) else []
