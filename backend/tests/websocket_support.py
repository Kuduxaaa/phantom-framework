"""
Helpers shared by the WebSocket tests: a real local echo server (aiohttp,
plain or TLS) driven through the proxy, raw frame builders, and direct
seeding of stored sessions.

The echo server answers every text and binary message with the same
message, answers pings with a pong of the same payload, and understands
a few text commands:

- `big:<n>` sends a binary message of n bytes;
- `burst:<n>` sends n short text messages;
- `close:<code>:<reason>` starts the close handshake from the server.
"""

import asyncio
import os
import ssl
import struct
import tempfile
import threading

from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional

import aiohttp

from aiohttp import web, WSMsgType
from fastapi.testclient import TestClient
from sqlalchemy import func, select

from app.models import FlowKind, FlowSource, ProxyFlow, WsFrame, WsSession
from tests.tls_server import self_signed_context


API = '/api/v1'

TOKEN = 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U'


async def echo(request: web.Request) -> web.WebSocketResponse:
    """
    The echo handler.
    """

    ws = web.WebSocketResponse(autoping=False, autoclose=False)
    await ws.prepare(request)

    while True:
        message = await ws.receive()

        if message.type == WSMsgType.TEXT and message.data.startswith('big:'):
            await ws.send_bytes(b'B' * int(message.data[4:]))

        elif message.type == WSMsgType.TEXT and message.data.startswith('burst:'):
            for index in range(int(message.data[6:])):
                await ws.send_str(f'burst {index}')

        elif message.type == WSMsgType.TEXT and message.data.startswith('close:'):
            _, code, reason = message.data.split(':', 2)
            await ws.close(code=int(code), message=reason.encode())

            return ws

        elif message.type == WSMsgType.TEXT:
            await ws.send_str(message.data)

        elif message.type == WSMsgType.BINARY:
            await ws.send_bytes(message.data)

        elif message.type == WSMsgType.PING:
            await ws.pong(message.data)

        elif message.type == WSMsgType.CLOSE:
            await ws.close(code=message.data, message=(message.extra or '').encode())

            return ws

        else:
            return ws


@dataclass
class EchoServer:
    """
    A running echo server.

    Attributes:
        url: Base WebSocket URL (`ws://` or `wss://`).
        port: TCP port.
    """

    url:  str
    port: int


@contextmanager
def echo_server(tls: bool = False) -> Iterator[EchoServer]:
    """
    Run the echo server on 127.0.0.1 in its own thread and loop. It
    accepts permessage-deflate when the client offers it.

    Args:
        tls: Serve `wss://` with a self-signed certificate.

    Yields:
        EchoServer.
    """

    loop = asyncio.new_event_loop()
    ready = threading.Event()
    state: Dict[str, Any] = {}

    async def handler(request: web.Request) -> web.StreamResponse:
        """
        Route every path to the echo handler.
        """

        return await echo(request)

    async def start() -> None:
        """
        Bind the server.
        """

        app = web.Application()
        app.router.add_get('/{tail:.*}', handler)

        context: Optional[ssl.SSLContext] = None

        if tls:
            state['directory'] = tempfile.mkdtemp()
            context = self_signed_context(Path(state['directory']))

        runner = web.AppRunner(app)
        await runner.setup()

        site = web.TCPSite(runner, '127.0.0.1', 0, ssl_context=context)
        await site.start()

        state['runner'] = runner
        state['port'] = site._server.sockets[0].getsockname()[1]

    def run() -> None:
        """
        Thread body.
        """

        asyncio.set_event_loop(loop)
        loop.run_until_complete(start())
        ready.set()
        loop.run_forever()

    thread = threading.Thread(target=run, daemon=True)
    thread.start()
    ready.wait(10)

    try:
        scheme = 'wss' if tls else 'ws'

        yield EchoServer(f'{scheme}://127.0.0.1:{state["port"]}', state['port'])

    finally:
        asyncio.run_coroutine_threadsafe(state['runner'].cleanup(), loop).result(10)
        loop.call_soon_threadsafe(loop.stop)
        thread.join(10)


def proxy_url(settings: Any) -> str:
    """
    The proxy's address for a client.
    """

    return f'http://127.0.0.1:{settings.PROXY_PORT}'


async def converse(url: str, proxy: str, script: List[Any], compress: int = 15) -> Dict[str, Any]:
    """
    Connect through the proxy and run a script of messages.

    Each step is ('text', str), ('binary', bytes), ('ping', bytes),
    ('expect', n) to read n replies, or ('close', code, reason) to close
    from the client; without a close step the script waits for the
    server's close.

    Returns:
        {replies: [(type, data)], close_code}.
    """

    replies: List[Any] = []

    async with aiohttp.ClientSession() as session:
        async with session.ws_connect(url, proxy=proxy, ssl=False, autoping=False, autoclose=False, compress=compress) as ws:
            for step in script:
                if step[0] == 'text':
                    await ws.send_str(step[1])

                elif step[0] == 'binary':
                    await ws.send_bytes(step[1])

                elif step[0] == 'ping':
                    await ws.ping(step[1])

                elif step[0] == 'expect':
                    for _ in range(step[1]):
                        message = await asyncio.wait_for(ws.receive(), 10)
                        replies.append((message.type, message.data))

                elif step[0] == 'close':
                    await ws.close(code=step[1], message=step[2].encode())

                    return {'replies': replies, 'close_code': ws.close_code}

            message = await asyncio.wait_for(ws.receive(), 10)
            replies.append((message.type, message.data, message.extra))

            await ws.close(code=message.data if message.type == WSMsgType.CLOSE else 1000)

            return {'replies': replies, 'close_code': ws.close_code}


def run_client(url: str, proxy: str, script: List[Any], compress: int = 15) -> Dict[str, Any]:
    """
    Run `converse` on a fresh loop in the calling thread.
    """

    return asyncio.run(converse(url, proxy, script, compress))


def frame(opcode: int, payload: bytes, fin: bool = True, mask: Optional[bytes] = None, rsv1: bool = False) -> bytes:
    """
    One raw RFC 6455 frame.

    Args:
        opcode: Opcode.
        payload: Unmasked payload.
        fin: Last frame of its message.
        mask: Masking key, None for an unmasked frame.
        rsv1: Compression bit.

    Returns:
        Frame bytes.
    """

    head = bytes([(0x80 if fin else 0) | (0x40 if rsv1 else 0) | opcode])
    marker = 0x80 if mask else 0

    if len(payload) < 126:
        head += bytes([marker | len(payload)])

    elif len(payload) < 65536:
        head += bytes([marker | 126]) + struct.pack('!H', len(payload))

    else:
        head += bytes([marker | 127]) + struct.pack('!Q', len(payload))

    if not mask:
        return head + payload

    masked = bytes(byte ^ mask[index % 4] for index, byte in enumerate(payload))

    return head + mask + masked


def random_mask() -> bytes:
    """
    A masking key.
    """

    return os.urandom(4)


def run(client: TestClient, coroutine_function: Any, *args: Any) -> Any:
    """
    Run an async function in the application's loop.
    """

    return client.portal.call(coroutine_function, *args)


def seed_session(client: TestClient, frames: List[Dict[str, Any]], host: str = '127.0.0.1', age_days: float = 0) -> int:
    """
    Store a WebSocket session directly: handshake flow, summary, frames.

    Each frame dict needs direction, opcode and payload; seq follows the
    list order.

    Returns:
        The flow id.
    """

    async def store() -> int:
        """
        Insert in one unit of work.
        """

        now = datetime.now(timezone.utc) - timedelta(days=age_days)

        async with client.app.state.container.session_factory() as session:
            flow = ProxyFlow(
                source           = FlowSource.PROXY,
                method           = 'GET',
                scheme           = 'https',
                host             = host,
                port             = 443,
                path             = '/socket',
                http_version     = 'HTTP/1.1',
                request_headers  = [['Upgrade', 'websocket'], ['Connection', 'Upgrade']],
                response_headers = [['Upgrade', 'websocket'], ['Connection', 'Upgrade']],
                status_code      = 101,
                in_scope         = True,
                kind             = FlowKind.WEBSOCKET.value,
                created_at       = now,
            )

            session.add(flow)
            await session.flush()

            stored = sum(len(item['payload']) for item in frames)

            session.add(WsSession(
                flow_id       = flow.id,
                client_frames = sum(1 for item in frames if item['direction'] == 'client'),
                server_frames = sum(1 for item in frames if item['direction'] == 'server'),
                stored_bytes  = stored,
                opened_at     = now,
            ))

            for seq, item in enumerate(frames, start=1):
                session.add(WsFrame(
                    flow_id      = flow.id,
                    seq          = seq,
                    direction    = item['direction'],
                    opcode       = item['opcode'],
                    payload      = item['payload'] or None,
                    size         = len(item['payload']),
                    wire_size    = len(item['payload']),
                    masked       = item['direction'] == 'client',
                    close_code   = item.get('close_code'),
                    close_reason = item.get('close_reason'),
                    observed_at  = now + timedelta(milliseconds=seq),
                ))

            await session.commit()

            return flow.id

    return client.portal.call(store)


def count_frames(client: TestClient, flow_id: Optional[int] = None) -> int:
    """
    Stored frame rows, of one flow or in total.
    """

    async def load() -> int:
        """
        Count in its own unit of work.
        """

        query = select(func.count(WsFrame.id))

        if flow_id is not None:
            query = query.where(WsFrame.flow_id == flow_id)

        async with client.app.state.container.session_factory() as session:
            return int(await session.scalar(query))

    return client.portal.call(load)


def count_sessions(client: TestClient) -> int:
    """
    Stored session summaries.
    """

    async def load() -> int:
        """
        Count in its own unit of work.
        """

        async with client.app.state.container.session_factory() as session:
            return int(await session.scalar(select(func.count(WsSession.id))))

    return client.portal.call(load)


def frames_url(flow_id: int) -> str:
    """
    The frames endpoint of a session.
    """

    return f'{API}/flows/{flow_id}/frames'
