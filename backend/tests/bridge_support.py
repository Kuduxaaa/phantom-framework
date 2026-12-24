"""
Agent Bridge helpers shared by the Bridge tests.

Agents are real: a token issued through the token service, then
`POST /bridge/hello` with it, exactly like a client connects. Their
requests carry the bearer token and `X-Phantom-Agent`.
"""

import uuid

from dataclasses import dataclass
from typing import Any, Dict, List, Optional

from fastapi.testclient import TestClient

from tests.agent_support import bearer, issue_token


BRIDGE = '/api/v1/bridge'


@dataclass
class BridgeAgent:
    """
    A connected Bridge agent.

    Attributes:
        token: Plaintext token.
        token_id: Token id.
        agent_id: Public agent id from hello.
        hello: The hello answer.
    """

    token:    str
    token_id: int
    agent_id: str
    hello:    Dict[str, Any]

    @property
    def headers(self) -> Dict[str, str]:
        """
        Headers of the agent's requests.
        """

        return {**bearer(self.token), 'X-Phantom-Agent': self.agent_id}


def connect(
    client:     TestClient,
    name:       str = 'agent-a',
    preset:     Optional[str] = 'research_assistant',
    grants:     Optional[Dict[str, List[str]]] = None,
    ) -> BridgeAgent:
    """
    Issue a token and say hello with it.
    """

    plaintext, token = issue_token(client, name, preset=None if grants else preset, grants=grants)
    response = client.post(f'{BRIDGE}/hello', headers=bearer(plaintext), json={
        'protocol':     '1',
        'client':       {'name': name, 'version': '0.1'},
        'capabilities': ['messages', 'tasks', 'streaming'],
    })

    assert response.status_code == 200, response.text

    return BridgeAgent(plaintext, token['id'], response.json()['agent_id'], response.json())


def workspace_of(client: TestClient, name: str = 'Lab') -> None:
    """
    Name the workspace.
    """

    response = client.patch('/api/v1/workspace', json={'name': name, 'target_domain': f'{name.lower()}.test'})

    assert response.status_code == 200, response.text


def conversation(client: TestClient, agent: Optional[BridgeAgent] = None, **fields: Any) -> Dict[str, Any]:
    """
    A conversation the user opens (with an agent, when given).
    """

    body = {'title': 'Test', **fields}

    if agent is not None:
        body['agent_id'] = agent.agent_id

    response = client.post(f'{BRIDGE}/conversations', json=body)

    assert response.status_code == 201, response.text

    return response.json()


def send(
    client:          TestClient,
    conversation_id: int,
    content:         str = 'hello',
    headers:         Optional[Dict[str, str]] = None,
    key:             Optional[str] = None,
    expect:          int = 201,
    **fields:        Any,
) -> Dict[str, Any]:
    """
    Send a message (the user's, unless agent headers are given).
    """

    response = client.post(
        f'{BRIDGE}/conversations/{conversation_id}/messages',
        headers = {**(headers or {}), 'Idempotency-Key': key or uuid.uuid4().hex},
        json    = {'content': content, **fields},
    )

    assert response.status_code == expect, response.text

    return response.json()


def task(client: TestClient, headers: Optional[Dict[str, str]] = None, expect: int = 201, **fields: Any) -> Dict[str, Any]:
    """
    Create a task (the user's, unless agent headers are given).
    """

    response = client.post(f'{BRIDGE}/tasks', headers=headers or {}, json={'action': 'summarise', **fields})

    assert response.status_code == expect, response.text

    return response.json()


def poll(client: TestClient, after: int = 0, headers: Optional[Dict[str, str]] = None) -> Dict[str, Any]:
    """
    The stored events after a cursor.
    """

    response = client.get(f'{BRIDGE}/events/poll', params={'after': after}, headers=headers or {})

    assert response.status_code == 200, response.text

    return response.json()


def services(client: TestClient, function) -> Any:
    """
    Run `function(BridgeServices)` in a unit of work of the application.
    """

    container = client.app.state.container

    async def run():
        """
        One unit of work.
        """

        async with container.session_factory() as session:
            return await function(container.bridge.services(session))

    return client.portal.call(run)


def error(response) -> Dict[str, Any]:
    """
    The error object of a refused request.
    """

    return response.json()['error']
