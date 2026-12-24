"""
Close handshakes on the plain path (`ws://`, message-level relay): the
close frames of both directions are stored, the session summary names
the code, reason and who closed, and the close travels end to end, for
client- and server-initiated closes. A session the proxy ends itself
(the proxy stops, as on a dev-server reload) is closed with `1001` on
both sides and recorded the same way instead of as "no close frame".
"""

import asyncio
import threading
import time

from typing import Any, Dict

import aiohttp

from aiohttp import WSMsgType
from fastapi.testclient import TestClient

from app.config import Settings
from tests.capture_support import start_proxy
from tests.test_websocket_capture import all_frames, session_flow
from tests.websocket_support import API, echo_server, proxy_url, run_client


def close_frames(frames: list) -> list:
    """
    (direction, close_code, close_reason) of every stored close frame.
    """

    return [(item['direction'], item['close_code'], item['close_reason']) for item in frames if item['opcode'] == 'close']


def test_plain_path_client_close_is_recorded(client: TestClient, workspace: dict, settings: Settings) -> None:
    """
    A client closing with 1000 "done" on `ws://`: both close frames are
    stored (the server's reply with its code) and the summary says the
    client closed with 1000 "done".
    """

    start_proxy(client)

    with echo_server() as server:
        result = run_client(f'{server.url}/client-close', proxy_url(settings), [
            ('text', 'hi'), ('expect', 1),
            ('close', 1000, 'done'),
        ], compress=0)

    assert result['close_code'] == 1000

    flow = session_flow(client)
    frames = all_frames(client, flow['id'])
    summary = flow['websocket']

    assert [(item['direction'], item['opcode']) for item in frames[:2]] == [('client', 'text'), ('server', 'text')]
    assert close_frames(frames) == [('client', 1000, 'done'), ('server', 1000, None)]
    assert summary['close_code'] == 1000 and summary['close_reason'] == 'done' and summary['closed_by'] == 'client'


def test_plain_path_server_close_is_recorded(client: TestClient, workspace: dict, settings: Settings) -> None:
    """
    A server closing with 4005 "later" on `ws://`: the client receives the
    code, both close frames are stored and the summary says the server
    closed with 4005 "later".
    """

    start_proxy(client)

    with echo_server() as server:
        result = run_client(f'{server.url}/server-close', proxy_url(settings), [
            ('text', 'hi'), ('expect', 1),
            ('text', 'close:4005:later'),
        ], compress=0)

    assert result['replies'][1][0] == WSMsgType.CLOSE and result['replies'][1][1] == 4005
    assert result['replies'][1][2] == 'later'

    flow = session_flow(client)
    frames = all_frames(client, flow['id'])
    summary = flow['websocket']

    assert close_frames(frames) == [('server', 4005, 'later'), ('client', 4005, None)]
    assert summary['close_code'] == 4005 and summary['close_reason'] == 'later' and summary['closed_by'] == 'server'


def test_plain_path_proxy_stop_closes_and_records(client: TestClient, workspace: dict, settings: Settings) -> None:
    """
    Stopping the proxy while a `ws://` session is open sends `1001` with
    the reason to the client (and the server), records both close frames
    and fills the summary; the stop does not wait for a peer to give up.
    """

    start_proxy(client)
    seen: Dict[str, Any] = {}

    async def converse(url: str) -> None:
        """
        Open a session, exchange one message, then wait for the close.
        """

        async with aiohttp.ClientSession() as session:
            async with session.ws_connect(url, proxy=proxy_url(settings), autoping=False, autoclose=False) as ws:
                await ws.send_str('hello')
                seen['reply'] = await asyncio.wait_for(ws.receive(), 10)
                seen['ready'] = True
                seen['close'] = await asyncio.wait_for(ws.receive(), 10)

                await ws.close(code=1001)

    with echo_server() as server:
        thread = threading.Thread(target=lambda: asyncio.run(converse(f'{server.url}/stopping')))
        thread.start()

        deadline = time.monotonic() + 10

        while 'ready' not in seen and time.monotonic() < deadline:
            time.sleep(0.05)

        started = time.monotonic()

        assert client.post(f'{API}/proxy/stop').status_code == 200
        assert time.monotonic() - started < 5

        thread.join(15)

    assert seen['close'].type == WSMsgType.CLOSE and seen['close'].data == 1001
    assert seen['close'].extra == 'Phantom proxy stopped'

    flow = session_flow(client)
    frames = all_frames(client, flow['id'])
    summary = flow['websocket']

    assert close_frames(frames) == [('client', 1001, 'Phantom proxy stopped'), ('server', 1001, 'Phantom proxy stopped')]
    assert summary['close_code'] == 1001 and summary['close_reason'] == 'Phantom proxy stopped'
    assert summary['closed_by'] == 'client'
