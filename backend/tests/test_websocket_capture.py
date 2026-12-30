"""
WebSocket capture through the running proxy against a real local echo
server: the tunnel path (`wss://` inside CONNECT, frames parsed from the
relayed bytes, permessage-deflate inflated) and the plain path (`ws://`,
message-level relay), caps, the capture filter and throttled events.
"""

import asyncio
import time

from aiohttp import WSMsgType
from fastapi.testclient import TestClient

from app.config import Settings
from app.runtime.ws_writer import WsWriter
from tests.capture_support import put_capture, start_proxy
from tests.test_proxy_intercept import wait_until
from tests.websocket_support import API, count_frames, count_sessions, echo_server, frames_url, proxy_url, run_client


def session_flow(client: TestClient, ) -> dict:
    """
    The workspace's only WebSocket flow, once its session has closed.
    """

    def closed() -> dict:
        """
        The flow when its session summary says it closed.
        """

        flows = client.get(f'{API}/flows', params={'kind': 'websocket'}).json()

        return flows[0] if flows and flows[0]['websocket'] and flows[0]['websocket']['closed_at'] else None

    return wait_until(closed)


def all_frames(client: TestClient, flow_id: int) -> list:
    """
    Every frame of a session.
    """

    return client.get(frames_url(flow_id), params={'limit': 1000}).json()['frames']


def trust_upstream(client: TestClient) -> None:
    """
    Accept the echo server's self-signed certificate.
    """

    assert client.put(f'{API}/proxy/tls', json={'insecure_hosts': ['127.0.0.1']}).status_code == 200


def test_tunnel_records_both_directions_with_deflate(client: TestClient, workspace: dict, settings: Settings) -> None:
    """
    `wss://` through CONNECT: the handshake is a websocket flow (101) and
    text, binary, ping/pong and the client's close are recorded in order
    with direction, masking and inflated payloads.
    """

    start_proxy(client)
    trust_upstream(client)

    with echo_server(tls=True) as server:
        result = run_client(f'{server.url}/chat', proxy_url(settings), [
            ('text', '{"hello":"world"}'), ('expect', 1),
            ('binary', b'\x00\x01\xff'), ('expect', 1),
            ('ping', b'p1'), ('expect', 1),
            ('close', 4001, 'bye'),
        ])

    assert [kind for kind, _data in result['replies']] == [WSMsgType.TEXT, WSMsgType.BINARY, WSMsgType.PONG]
    assert result['close_code'] == 4001

    flow = session_flow(client)
    detail = client.get(f'{API}/flows/{flow["id"]}').json()
    summary = flow['websocket']

    assert flow['kind'] == 'websocket' and flow['status_code'] == 101 and flow['path'] == '/chat'
    assert detail['kind'] == 'websocket' and detail['websocket']['client_frames'] == summary['client_frames']
    assert summary['client_frames'] == 4 and summary['server_frames'] == 4 and summary['dropped_frames'] == 0
    assert summary['close_code'] == 4001 and summary['close_reason'] == 'bye' and summary['closed_by'] == 'client'
    assert 'permessage-deflate' in (summary['extensions'] or '')

    frames = all_frames(client, flow['id'])
    pairs = [(item['direction'], item['opcode']) for item in frames]

    assert pairs == [
        ('client', 'text'), ('server', 'text'),
        ('client', 'binary'), ('server', 'binary'),
        ('client', 'ping'), ('server', 'pong'),
        ('client', 'close'), ('server', 'close'),
    ]
    assert [item['seq'] for item in frames] == list(range(1, 9))
    assert frames[0]['payload'] == {'encoding': 'utf-8', 'content': '{"hello":"world"}', 'kind': 'text', 'bytes': 17, 'clipped': False}
    assert frames[0]['compressed'] and frames[0]['inflated'] and frames[0]['masked']
    assert not frames[1]['masked'] and frames[1]['payload']['content'] == '{"hello":"world"}'
    assert frames[2]['payload']['encoding'] == 'base64' and frames[2]['payload']['content'] == 'AAH/'
    assert frames[6]['close_code'] == 4001 and frames[6]['close_reason'] == 'bye'
    assert frames[7]['close_code'] == 4001


def test_tunnel_without_compression(client: TestClient, workspace: dict, settings: Settings) -> None:
    """
    Without permessage-deflate payloads are recorded as sent, and the
    server-initiated close is attributed to the server.
    """

    start_proxy(client)
    trust_upstream(client)

    with echo_server(tls=True) as server:
        run_client(f'{server.url}/raw', proxy_url(settings), [('text', 'plain'), ('expect', 1), ('text', 'close:4002:done')], compress=0)

    flow = session_flow(client)
    frames = all_frames(client, flow['id'])

    assert not frames[0]['compressed'] and frames[0]['payload']['content'] == 'plain'
    assert flow['websocket']['closed_by'] == 'server' and flow['websocket']['close_code'] == 4002
    assert frames[-2]['direction'] == 'server' and frames[-2]['close_reason'] == 'done'


def test_plain_path_records_handshake_and_messages(client: TestClient, workspace: dict, settings: Settings) -> None:
    """
    `ws://` on the plain path: the handshake is now recorded (it was not
    before), pings travel end to end, and a server close is relayed with
    its code.
    """

    start_proxy(client)

    with echo_server() as server:
        result = run_client(f'{server.url}/plain?room=1', proxy_url(settings), [
            ('text', 'hi'), ('expect', 1),
            ('binary', b'\xde\xad'), ('expect', 1),
            ('ping', b'x'), ('expect', 1),
            ('text', 'close:4003:server says bye'),
        ])

    assert result['replies'][2] == (WSMsgType.PONG, b'x')
    assert result['replies'][3][0] == WSMsgType.CLOSE and result['replies'][3][1] == 4003

    flow = session_flow(client)
    frames = all_frames(client, flow['id'])
    pairs = [(item['direction'], item['opcode']) for item in frames]

    assert flow['scheme'] == 'http' and flow['query'] == 'room=1' and flow['status_code'] == 101
    assert pairs[:7] == [
        ('client', 'text'), ('server', 'text'),
        ('client', 'binary'), ('server', 'binary'),
        ('client', 'ping'), ('server', 'pong'),
        ('client', 'text'),
    ]
    assert pairs[7:] == [('server', 'close'), ('client', 'close')]
    assert frames[7]['close_code'] == 4003 and frames[7]['close_reason'] == 'server says bye'
    assert flow['websocket']['closed_by'] == 'server'


def test_plain_path_refused_upstream_is_a_502_and_recorded(client: TestClient, workspace: dict, settings: Settings) -> None:
    """
    An upstream that does not accept the upgrade gives the client a 502
    and records the attempt as a failed HTTP flow, with no session.
    """

    import httpx

    start_proxy(client)

    with echo_server() as server:
        port = server.port

    with httpx.Client(proxy=proxy_url(settings), timeout=10, trust_env=False) as browser:
        response = browser.get(f'http://127.0.0.1:{port}/gone', headers={
            'Upgrade':               'websocket',
            'Connection':            'Upgrade',
            'Sec-WebSocket-Key':     'dGhlIHNhbXBsZSBub25jZQ==',
            'Sec-WebSocket-Version': '13',
        })

    assert response.status_code == 502

    flows = wait_until(lambda: client.get(f'{API}/flows').json())

    assert flows[0]['kind'] == 'http' and flows[0]['error'] and flows[0]['websocket'] is None
    assert count_sessions(client) == 0


def test_large_messages_are_truncated_and_session_caps_apply(client: TestClient, workspace: dict, settings: Settings) -> None:
    """
    A message larger than the body limit keeps its first bytes with its
    full size; past the frame cap messages are dropped and counted in the
    summary and the capture counters.
    """

    put_capture(client, max_body_bytes=1024, ws_max_frames=6, ws_max_bytes=1500)
    start_proxy(client)
    trust_upstream(client)

    with echo_server(tls=True) as server:
        run_client(f'{server.url}/big', proxy_url(settings), [
            ('text', 'big:5000'), ('expect', 1),
            ('text', 'burst:6'), ('expect', 6),
            ('close', 1000, ''),
        ], compress=0)

    flow = session_flow(client)
    frames = all_frames(client, flow['id'])
    big = frames[1]

    assert big['opcode'] == 'binary' and big['size'] == 5000 and big['truncated'] and big['payload']['bytes'] == 1024
    assert len(frames) == 6 and flow['websocket']['dropped_frames'] == 5
    assert flow['websocket']['stored_bytes'] <= 1500
    assert flow['websocket']['server_bytes'] >= 5000
    assert client.get(f'{API}/proxy/capture').json()['counters']['ws_dropped_frames'] == 5

    detail = client.get(f'{frames_url(flow["id"])}/2').json()

    assert detail['payload']['bytes'] == 1024 and detail['payload']['content'] == 'B' * 1024


def test_skipped_handshake_records_no_frames(client: TestClient, workspace: dict, settings: Settings) -> None:
    """
    A handshake the capture filter excludes is relayed but neither the
    flow nor any frame of it is recorded.
    """

    put_capture(client, rules=[{'action': 'exclude', 'field': 'path', 'operator': 'starts_with', 'value': '/skip'}])
    start_proxy(client)
    trust_upstream(client)

    with echo_server(tls=True) as server:
        result = run_client(f'{server.url}/skip/me', proxy_url(settings), [('text', 'still relayed'), ('expect', 1), ('close', 1000, '')])

    assert result['replies'][0] == (WSMsgType.TEXT, 'still relayed')

    wait_until(lambda: client.get(f'{API}/proxy/status').json()['skipped'] == 1)
    time.sleep(0.6)

    assert client.get(f'{API}/flows').json() == []
    assert count_frames(client) == 0 and count_sessions(client) == 0


def test_frame_events_are_throttled_and_close_is_announced(client: TestClient, workspace: dict, settings: Settings) -> None:
    """
    A burst of messages produces a few `proxy.ws.frames` events (not one
    per frame) whose last one covers every frame, then one
    `proxy.ws.closed`.
    """

    bus = client.app.state.container.bus
    inbox = bus.subscribe(maxsize=10_000)

    start_proxy(client)
    trust_upstream(client)

    with echo_server(tls=True) as server:
        run_client(f'{server.url}/burst', proxy_url(settings), [('text', 'burst:300'), ('expect', 300), ('close', 1000, '')], compress=0)

    session_flow(client)
    events = []

    async def drain() -> None:
        """
        Collect events until the close was announced.
        """

        while not any(event.type == 'proxy.ws.closed' for event in events):
            events.append(await asyncio.wait_for(inbox.get(), 5))

    client.portal.call(drain)
    inbox.close()

    frames_events = [event for event in events if event.type == 'proxy.ws.frames']
    closed = [event for event in events if event.type == 'proxy.ws.closed']

    assert 1 <= len(frames_events) <= 10
    assert frames_events[-1].data['last_seq'] == 303 and frames_events[-1].data['total'] == 303
    assert sum(event.data['count'] for event in frames_events) == 303
    assert len(closed) == 1 and closed[0].data['close_code'] == 1000
    assert count_frames(client) == 303


def test_session_cleared_while_open_stops_recording(client: TestClient, workspace: dict, settings: Settings) -> None:
    """
    Clearing history while a session is open deletes its frames; later
    messages are relayed but not written, and the writer keeps working.
    """

    import aiohttp

    start_proxy(client)
    trust_upstream(client)

    async def script(url: str) -> None:
        """
        Talk, clear the history mid-session, talk again.
        """

        async with aiohttp.ClientSession() as session:
            async with session.ws_connect(url, proxy=proxy_url(settings), ssl=False, compress=0) as ws:
                await ws.send_str('before')
                await ws.receive()

                wait_until(lambda: count_frames(client) == 2)
                assert client.delete(f'{API}/flows').json() == {'deleted': 1, 'kept': 0}

                await ws.send_str('after')

                assert (await ws.receive()).data == 'after'

                await ws.close()

    with echo_server(tls=True) as server:
        asyncio.run(script(f'{server.url}/cleared'))

    time.sleep(0.8)

    assert count_frames(client) == 0 and count_sessions(client) == 0

    with echo_server(tls=True) as server:
        run_client(f'{server.url}/next', proxy_url(settings), [('text', 'again'), ('expect', 1), ('close', 1000, '')], compress=0)

    flow = session_flow(client)

    assert flow['path'] == '/next' and count_frames(client, flow['id']) == 4


def test_stopping_lets_a_write_in_progress_finish() -> None:
    """
    Cancelling the writer in the middle of a write would lose the frames
    it had already taken.
    """

    async def stop_while_writing() -> list:
        writer = WsWriter(None, None, None)
        begun, steps = asyncio.Event(), []

        async def flush(final: bool = False) -> None:
            steps.append('begun')
            begun.set()
            await asyncio.sleep(0.05)
            steps.append('written')

        writer.flush = flush
        writer.start()
        writer.wake()
        await begun.wait()
        await writer.close()

        return steps

    assert asyncio.run(stop_while_writing()) == ['begun', 'written', 'begun', 'written']
