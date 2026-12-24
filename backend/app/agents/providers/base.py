"""
The adapter interface and what every adapter shares: the guarded client,
streaming a POST as server-sent events, and turning HTTP and network
failures into `ErrorEvent`s with stable codes (`failures`).

An adapter never retries and never logs request or response content; the
runtime decides about retrying transient errors.
"""

import asyncio
import json

from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import Any, AsyncIterator, Dict, List, Mapping, Optional

import httpx

from app.agents.providers.failures import MESSAGE_LIMIT, http_failure, network_failure
from app.agents.providers.sse import SseEvent, parse_lines
from app.agents.providers.transport import Resolver, guarded_client
from app.agents.providers.types import Capabilities, ChatRequest, ErrorEvent, ModelInfo, StreamEvent
from app.core.agents.egress import EgressRule
from app.core.exceptions import EgressRefusedError, ProviderFailedError
from app.core.redaction import redact_text


@dataclass(frozen=True)
class ProviderConfig:
    """
    What an adapter needs to reach one provider.

    Attributes:
        base_url: API base URL.
        api_key: Credential, if the provider needs one.
        rule: Egress rule.
        timeout: Request timeout in seconds.
        resolve: Resolver override (tests).
    """

    base_url: str
    api_key:  Optional[str]
    rule:     EgressRule
    timeout:  float = 60.0
    resolve:  Optional[Resolver] = None

    def url(self, path: str) -> str:
        """
        The base URL joined with a path.
        """

        return self.base_url.rstrip('/') + '/' + path.lstrip('/')


class Adapter(ABC):
    """
    One family of provider APIs.

    Attributes:
        config: How to reach the provider.
    """

    capabilities = Capabilities()

    def __init__(self, config: ProviderConfig):
        self.config = config

    def client(self) -> httpx.AsyncClient:
        """
        A guarded client for this provider.
        """

        return guarded_client(self.config.base_url, self.config.rule, self.config.timeout, self.config.resolve)

    @abstractmethod
    def headers(self) -> Dict[str, str]:
        """
        Request headers, credentials included.
        """

    @abstractmethod
    async def list_models(self) -> List[ModelInfo]:
        """
        Models the provider offers.

        Raises:
            ProviderFailedError: The provider refused or failed.
        """

    @abstractmethod
    def events(self, request: ChatRequest) -> AsyncIterator[StreamEvent]:
        """
        Stream one answer in the internal format.
        """

    async def test(self) -> List[ModelInfo]:
        """
        Check the connection and the credential by listing models.

        Raises:
            ProviderFailedError: The provider refused or failed.
        """

        return await self.list_models()

    async def stream(self, request: ChatRequest, cancel: Optional[asyncio.Event] = None) -> AsyncIterator[StreamEvent]:
        """
        Stream one answer; stops with `interrupted` once `cancel` is set.
        """

        async for event in self.events(request):
            if cancel is not None and cancel.is_set():
                yield ErrorEvent('interrupted', 'Stopped')

                return

            yield event

    async def get_json(self, path: str, params: Optional[Mapping[str, str]] = None) -> Any:
        """
        GET a JSON document.

        Raises:
            ProviderFailedError: HTTP or network failure.
        """

        try:
            async with self.client() as client:
                response = await client.get(self.config.url(path), headers=self.headers(), params=params)

        except EgressRefusedError:
            raise

        except httpx.HTTPError as error:
            failed = self.network_failure(error)

            raise ProviderFailedError(failed.message, failed.code) from None

        if response.status_code >= 300:
            failed = self.http_failure(response.status_code, response.text, response.headers)

            raise ProviderFailedError(failed.message, failed.code, {'status': response.status_code, 'retry_after': failed.retry_after})

        try:
            return response.json()

        except ValueError:
            raise ProviderFailedError('The provider did not answer with JSON', 'unavailable') from None

    async def post_events(self, path: str, body: Dict[str, Any], params: Optional[Mapping[str, str]] = None) -> AsyncIterator[SseEvent]:
        """
        POST and read the answer as server-sent events. A failure is
        yielded as one `('error', json)` pair carrying an `ErrorEvent`.
        """

        try:
            async with self.client() as client:
                async with client.stream('POST', self.config.url(path), headers=self.headers(), json=body, params=params) as response:
                    if response.status_code >= 300:
                        text = (await response.aread()).decode('utf-8', errors='replace')
                        failed = self.http_failure(response.status_code, text, response.headers)

                        yield ('phantom.error', json.dumps(failed.__dict__))

                        return

                    async for event in parse_lines(response.aiter_lines()):
                        yield event

        except EgressRefusedError as error:
            yield ('phantom.error', json.dumps(ErrorEvent('unavailable', error.message).__dict__))

        except httpx.HTTPError as error:
            yield ('phantom.error', json.dumps(self.network_failure(error).__dict__))

    @staticmethod
    def phantom_error(data: str) -> ErrorEvent:
        """
        The `ErrorEvent` of a `phantom.error` pair.
        """

        return ErrorEvent(**json.loads(data))

    def clean(self, text: str) -> str:
        """
        A provider message safe to show: the credential and anything that
        looks like one masked, bounded.
        """

        key = self.config.api_key

        if key:
            text = text.replace(key, '••••')

        return redact_text(text)[:MESSAGE_LIMIT]

    def http_failure(self, status: int, body: str, headers: Mapping[str, str]) -> ErrorEvent:
        """
        The error of an HTTP failure (`app.agents.providers.failures`).
        """

        return http_failure(status, body, headers, self.clean)

    @staticmethod
    def network_failure(error: httpx.HTTPError) -> ErrorEvent:
        """
        The error of a network failure (`app.agents.providers.failures`).
        """

        return network_failure(error)


def parsed_arguments(raw: Any) -> Dict[str, Any]:
    """
    Tool call arguments as an object, whatever form they came in.
    """

    if isinstance(raw, dict):
        return raw

    try:
        value = json.loads(raw or '{}')

    except (TypeError, ValueError):
        return {'_unparsed': str(raw)[:2000]}

    return value if isinstance(value, dict) else {'_value': value}
