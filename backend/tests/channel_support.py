"""
A scripted Claude Code for the channel tests.

The channel's MCP server runs in process on memory streams; `FakeClaude`
plays Claude Code's side of the stdio connection: it sends JSON-RPC
requests and notifications, matches responses by id, and collects every
notification the server writes (the channel events among them). Phantom
itself runs for real on a port (`tests.bridge_live`).
"""

from contextlib import asynccontextmanager
from dataclasses import replace
from typing import Any, AsyncIterator, Dict, List, Optional

import anyio
import httpx

from mcp.shared._context_streams import create_context_streams
from mcp.shared.message import SessionMessage
from mcp.types import JSONRPCNotification, JSONRPCRequest

from app.mcp.channel import ChannelConfig, serve_channel
from tests.bridge_live import Live


BRIDGE = '/api/v1/bridge'

CHANNEL = 'notifications/claude/channel'


class FakeClaude:
    """
    Claude Code's end of the stdio connection.

    Attributes:
        notifications: Every notification received, in order.
    """

    def __init__(self, send_stream: Any, receive_stream: Any):
        self.send_stream = send_stream
        self.receive_stream = receive_stream
        self.next_id = 0
        self.answers: Dict[int, Dict[str, Any]] = {}
        self.notifications: List[Dict[str, Any]] = []
        self.changed = anyio.Event()

    async def read(self) -> None:
        """
        Collect responses and notifications until the server closes.
        """

        async for message in self.receive_stream:
            body = message.message.model_dump(by_alias=True, exclude_unset=True)

            if 'id' in body and 'method' not in body:
                self.answers[body['id']] = body

            elif 'method' in body:
                self.notifications.append(body)

            self.changed.set()
            self.changed = anyio.Event()

    async def request(self, method: str, params: Optional[Dict[str, Any]] = None, timeout: float = 10.0) -> Dict[str, Any]:
        """
        Send a request; its whole JSON-RPC answer.
        """

        self.next_id += 1
        request_id = self.next_id

        await self.send_stream.send(SessionMessage(JSONRPCRequest(jsonrpc='2.0', id=request_id, method=method, params=params or {})))

        with anyio.fail_after(timeout):
            while request_id not in self.answers:
                await self.changed.wait()

        return self.answers[request_id]

    async def notify(self, method: str, params: Optional[Dict[str, Any]] = None) -> None:
        """
        Send a notification.
        """

        await self.send_stream.send(SessionMessage(JSONRPCNotification(jsonrpc='2.0', method=method, params=params or {})))

    async def initialize(self) -> Dict[str, Any]:
        """
        The handshake Claude Code performs; the initialize result.
        """

        answer = await self.request('initialize', {
            'protocolVersion': '2025-06-18',
            'capabilities':    {},
            'clientInfo':      {'name': 'claude-code', 'version': '2.1.300'},
        })

        await self.notify('notifications/initialized')

        return answer['result']

    def received(self, method: str = CHANNEL) -> List[Dict[str, Any]]:
        """
        The params of every notification of one method.
        """

        return [item.get('params') or {} for item in self.notifications if item['method'] == method]

    async def wait_for(self, method: str = CHANNEL, count: int = 1, timeout: float = 15.0) -> List[Dict[str, Any]]:
        """
        Wait until `count` notifications of a method arrived.
        """

        with anyio.fail_after(timeout):
            while len(self.received(method)) < count:
                await self.changed.wait()

        return self.received(method)


def channel_config(live: Live, token: str, **fields: Any) -> ChannelConfig:
    """
    A channel configuration for a live application.
    """

    config = ChannelConfig(mcp_url=f'{live.base}/mcp', bridge_url=f'{live.base}{BRIDGE}', token=token)

    return replace(config, **fields)


@asynccontextmanager
async def claude_session(config: ChannelConfig, http: Optional[httpx.AsyncClient] = None, initialize: bool = True) -> AsyncIterator[FakeClaude]:
    """
    Run the channel and a scripted Claude Code against it.

    Yields:
        The scripted client, initialized unless asked otherwise.
    """

    to_server, server_reads = create_context_streams[Any](64)
    server_writes, from_server = create_context_streams[Any](64)
    claude = FakeClaude(to_server, from_server)

    async with anyio.create_task_group() as group:
        group.start_soon(serve_channel, config, server_reads, server_writes, http)
        group.start_soon(claude.read)

        if initialize:
            await claude.initialize()

        try:
            yield claude

        finally:
            group.cancel_scope.cancel()


async def user(live: Live, method: str, path: str, **kwargs: Any) -> Any:
    """
    One request as Phantom's user (no Authorization); the decoded body.
    """

    async with httpx.AsyncClient(base_url=live.base) as http:
        response = await http.request(method, path, **kwargs)

    assert response.status_code < 400, response.text

    return response.json()


async def same_agent(live: Live, token: str) -> str:
    """
    The public id of the token's `claude-code` agent (the channel's).
    """

    async with httpx.AsyncClient(base_url=live.base) as http:
        hello = await http.post(f'{BRIDGE}/hello', headers={'Authorization': f'Bearer {token}'}, json={'protocol': '1', 'client': {'name': 'claude-code'}})

    return hello.json()['agent_id']


async def lab(live: Live, token: str) -> Dict[str, Any]:
    """
    A workspace and a conversation of the user with the channel's agent.
    """

    workspace = await user(live, 'PATCH', '/api/v1/workspace', json={'name': 'Channel lab', 'target_domain': 'channel.test'})
    agent_id = await same_agent(live, token)
    chat = await user(live, 'POST', f'{BRIDGE}/conversations', json={'agent_id': agent_id})

    return {'workspace': workspace, 'agent_id': agent_id, 'chat': chat}


async def say(live: Live, conversation_id: int, text: str, key: str, refs: Optional[list] = None) -> Dict[str, Any]:
    """
    The user writes in a conversation.
    """

    return await user(live, 'POST', f'{BRIDGE}/conversations/{conversation_id}/messages', headers={'Idempotency-Key': key}, json={'content': text, 'refs': refs or []})
