"""
The MCP server switch (`mcp.enabled`): default on; off refuses agents on
both MCP endpoints and the Bridge with `503 mcp_disabled` before any
token check, closes open agent streams, leaves the interface working;
only the user can change it; the launch facts name this machine.
"""

import asyncio
import json
import sys

from pathlib import Path

import httpx

from fastapi.testclient import TestClient

from app.core.agents.launcher import SERVER_SCRIPT, base_url
from app.core.redaction.channel import agent_call
from app.core.exceptions import PermissionDeniedError
from app.services.agents import AgentServices
from tests.agent_support import bearer
from tests.bridge_live import Live, serve
from tests.bridge_support import BRIDGE, connect
from tests.test_bridge_events import read_events
from tests.test_mcp import rpc


SWITCH = '/api/v1/settings/mcp'


def test_switch_defaults_on_and_names_this_machine(client: TestClient) -> None:
    """
    A fresh workstation has MCP on; the launch facts are this
    interpreter, this repository's script and the backend's own port.
    """

    read = client.get(SWITCH).json()

    assert read['enabled'] is True
    assert read['launcher']['python'] == sys.executable
    assert read['launcher']['script'] == str(SERVER_SCRIPT) and read['launcher']['script'].endswith('mcp_server.py')
    assert read['launcher']['platform'] == sys.platform and read['launcher']['base_url'].startswith('http://')
    assert 'wsl_distro' in read['launcher'] and read['launcher']['container'] in (True, False)

    assert base_url(('0.0.0.0', 8000)) == 'http://127.0.0.1:8000'
    assert base_url(('::1', 9000)) == 'http://[::1]:9000'
    assert base_url(None) == 'http://127.0.0.1:8000'


def test_off_refuses_agents_everywhere_but_not_the_user(client: TestClient) -> None:
    """
    Off: both MCP paths, with or without a valid token, and every agent
    Bridge call answer 503 mcp_disabled; the user's own Bridge calls work.
    On again: agents are back.
    """
    agent = connect(client, 'switch-agent')

    assert client.put(SWITCH, json={'enabled': False}).json()['enabled'] is False
    assert client.get(SWITCH).json()['enabled'] is False

    for path in ('/mcp', '/api/v1/mcp'):
        for token in (None, agent.token, 'phm_pat_not_a_token'):
            response = rpc(client, 'tools/list', path=path, token=token)
            body = response.json()

            assert response.status_code == 503 and body['error']['code'] == 'mcp_disabled', (path, token, response.text)
            assert 'Settings' in body['error']['message']

    hello = client.post(f'{BRIDGE}/hello', headers=bearer(agent.token), json={'protocol': '1', 'client': {'name': 'switch-agent'}})
    events = client.get(f'{BRIDGE}/events/poll', headers=agent.headers)
    bogus = client.get(f'{BRIDGE}/events/poll', headers=bearer('phm_pat_bogus'))

    assert [hello.status_code, events.status_code, bogus.status_code] == [503, 503, 503]
    assert {hello.json()['error']['code'], events.json()['error']['code'], bogus.json()['error']['code']} == {'mcp_disabled'}

    user = client.post(f'{BRIDGE}/conversations', json={'agent_id': agent.agent_id})

    assert user.status_code == 201

    client.put(SWITCH, json={'enabled': True})

    assert client.get(f'{BRIDGE}/events/poll', headers=agent.headers).status_code == 200
    assert rpc(client, 'tools/list', token=agent.token).status_code == 200


def test_only_the_user_can_switch(client: TestClient) -> None:
    """
    Agent transports (Authorization, MCP headers) are refused at the
    route; the service refuses inside an agent call; nothing changes.
    """

    agent = connect(client, 'switch-intruder')

    with_token = client.put(SWITCH, headers=bearer(agent.token), json={'enabled': False})
    with_mcp = client.put(SWITCH, headers={'Mcp-Session-Id': 'x'}, json={'enabled': False})

    assert with_token.status_code == 403 and with_mcp.status_code == 403
    assert with_token.json()['error']['code'] == 'agent_token'
    assert with_mcp.json()['error']['details'] == {'setting': 'mcp.enabled'}

    async def as_agent():
        """
        Try the use case on an agent's behalf.
        """

        container = client.app.state.container

        async with container.session_factory() as session:
            with agent_call():
                try:
                    await AgentServices(session, container.bus, container.agents).switch.set(False)

                except PermissionDeniedError as error:
                    return error.code

        return None

    assert client.portal.call(as_agent) == 'permission_denied'
    assert client.get(SWITCH).json()['enabled'] is True


def test_off_closes_open_agent_streams(tmp_path: Path) -> None:
    """
    An open Bridge stream ends with stream.closed {reason: mcp_disabled}
    when the user turns MCP off, and no agent stream stays open.
    """

    async def scenario(live: Live):
        """
        Listen, switch off, read the end of the stream.
        """

        issued = await live.token('switch-stream')
        headers = bearer(issued.plaintext)

        async with httpx.AsyncClient(base_url=live.base) as http:
            hello = (await http.post(f'{BRIDGE}/hello', headers=headers, json={'protocol': '1', 'client': {'name': 'switch-stream'}})).json()

        headers['X-Phantom-Agent'] = hello['agent_id']

        async def switch_off_later():
            """
            Turn MCP off once the stream is open.
            """

            while live.container.agents.streams.count() == 0:
                await asyncio.sleep(0.05)

            async with httpx.AsyncClient(base_url=live.base) as http:
                await http.put(SWITCH, json={'enabled': False})

        switcher = asyncio.create_task(switch_off_later())
        events = await read_events(live, headers, 1, stop_types=('stream.closed',))

        await switcher

        async with httpx.AsyncClient(base_url=live.base) as http:
            refused = await http.get(f'{BRIDGE}/events/poll', headers=headers)

        return events, refused.status_code, json.loads(refused.text)['error']['code'], live.container.agents.streams.count()

    events, status, code, open_streams = asyncio.run(serve(tmp_path, scenario))
    closed = next(event for event in events if event['event'] == 'stream.closed')

    assert closed['data'] == {'reason': 'mcp_disabled'}
    assert status == 503 and code == 'mcp_disabled' and open_streams == 0
