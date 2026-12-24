"""
Model provider helpers shared by the provider tests.

Providers are configured through the real REST API. Turns run in the
application's real provider runtime; only the model is scripted: a
`ScriptedAdapter` installed through the runtime's adapter factory (the
seam production uses for the catalog's adapters) answers each round
with the events a test gives and records the requests it received.
Nothing reaches a network.
"""

import asyncio
import time
import uuid

from typing import Any, Callable, Dict, List, Optional, Sequence

from fastapi.testclient import TestClient

from app.agents.providers import Adapter, ProviderConfig
from app.agents.providers.types import ChatRequest, DoneEvent, ModelInfo, StreamEvent, TextDelta, UsageEvent


PROVIDERS = '/api/v1/connections/providers'

BRIDGE = '/api/v1/bridge'


class ScriptedAdapter(Adapter):
    """
    An adapter answering from a script.

    Attributes:
        rounds: One list of events per request, consumed in order; an
            `asyncio.Event` in a list makes the round wait for it.
        requests: Requests received.
        configs: Configurations it was built with.
    """

    def __init__(self, rounds: Sequence[List[Any]]):
        super().__init__(ProviderConfig('http://127.0.0.1:11434/v1', None, None))

        self.rounds = list(rounds)
        self.requests: List[ChatRequest] = []
        self.configs: List[ProviderConfig] = []

    def headers(self) -> Dict[str, str]:
        """
        No headers.
        """

        return {}

    async def list_models(self) -> List[ModelInfo]:
        """
        Two models.
        """

        return [ModelInfo('scripted-small', 'Scripted small'), ModelInfo('scripted-large', 'Scripted large', 128_000)]

    async def events(self, request: ChatRequest):
        """
        The next round of the script.
        """

        self.requests.append(request)
        script = self.rounds.pop(0) if self.rounds else [TextDelta('ok'), UsageEvent(1, 1), DoneEvent()]

        for item in script:
            if isinstance(item, asyncio.Event):
                await item.wait()

            elif isinstance(item, float):
                await asyncio.sleep(item)

            else:
                yield item


def install(client: TestClient, rounds: Sequence[List[StreamEvent]]) -> ScriptedAdapter:
    """
    Answer every provider of the application from a script.
    """

    adapter = ScriptedAdapter(rounds)

    def factory(kind: str, config: ProviderConfig) -> Adapter:
        """
        The scripted adapter, whatever the kind.
        """

        adapter.configs.append(config)

        return adapter

    client.app.state.container.providers.state.adapter_factory = factory

    return adapter


def create_provider(client: TestClient, **fields) -> dict:
    """
    A local provider with a model (overridable fields).
    """

    body = {
        'kind':            'ollama',
        'display_name':    'Local model',
        'base_url':        'http://127.0.0.1:11434/v1',
        'mode':            'local',
        'local_confirmed': True,
        'model':           'scripted-small',
        **fields,
    }

    response = client.post(PROVIDERS, json=body)

    assert response.status_code == 201, response.text

    return response.json()


def set_grants(client: TestClient, provider_id: int, **body) -> dict:
    """
    Change a provider's grants.
    """

    response = client.put(f'{PROVIDERS}/{provider_id}/grants', json=body)

    assert response.status_code == 200, response.text

    return response.json()


def workspace_of(client: TestClient, name: str = 'Lab') -> None:
    """
    Name the workspace.
    """

    response = client.patch('/api/v1/workspace', json={'name': name, 'target_domain': f'{name.lower()}.test'})

    assert response.status_code == 200, response.text


def conversation(client: TestClient, provider: dict, confirm: bool = True, **fields) -> dict:
    """
    A conversation with a provider's agent.
    """

    body = {'agent_id': provider['agent_id'], 'confirm_sharing': confirm, **fields}
    response = client.post(f'{BRIDGE}/conversations', json=body)

    assert response.status_code == 201, response.text

    return response.json()


def send(client: TestClient, conversation_id: int, text: str, refs: Optional[list] = None, share_sensitive: bool = False) -> dict:
    """
    Send a user message.
    """

    body = {'content': text, 'refs': refs or [], 'share_sensitive': share_sensitive}
    response = client.post(f'{BRIDGE}/conversations/{conversation_id}/messages', json=body, headers={'Idempotency-Key': uuid.uuid4().hex})

    assert response.status_code == 201, response.text

    return response.json()


def messages(client: TestClient, conversation_id: int) -> List[dict]:
    """
    Every message of a conversation.
    """

    return client.get(f'{BRIDGE}/conversations/{conversation_id}/messages', params={'limit': 200}).json()['items']


def tasks(client: TestClient, ) -> List[dict]:
    """
    Tasks of a workspace, newest first.
    """

    return client.get(f'{BRIDGE}/tasks', params={}).json()


def approvals(client: TestClient, ) -> List[dict]:
    """
    Approvals of a workspace, newest first.
    """

    return client.get(f'{BRIDGE}/approvals', params={}).json()


def wait_for(check: Callable[[], Any], timeout: float = 8.0, step: float = 0.05) -> Any:
    """
    Poll until `check()` is truthy.

    Raises:
        AssertionError: Timed out.
    """

    deadline = time.monotonic() + timeout

    while time.monotonic() < deadline:
        value = check()

        if value:
            return value

        time.sleep(step)

    raise AssertionError('timed out waiting')


def task_done(client: TestClient, ) -> Optional[dict]:
    """
    The newest task once it is final.
    """

    found = tasks(client)

    return found[0] if found and found[0]['state'] in ('completed', 'failed', 'cancelled', 'expired') else None
