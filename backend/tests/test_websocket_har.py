"""
WebSocket sessions in HAR: `_webSocketMessages` on export (redacted by
the export policy, bounded for MCP), import of Phantom's own files and of
Chrome-style files, the capture limits on import, and the round trip.
"""

import base64
import json

from fastapi.testclient import TestClient

from tests.capture_support import put_capture
from tests.har_support import exported, har, imported
from tests.test_mcp import tool
from tests.test_mcp_redaction import set_policy
from tests.websocket_support import API, TOKEN, frames_url, seed_session


def session_frames() -> list:
    """
    Text with a token, binary, ping, pong and a close with a reason.
    """

    return [
        {'direction': 'client', 'opcode': 1, 'payload': json.dumps({'token': TOKEN}).encode()},
        {'direction': 'server', 'opcode': 1, 'payload': 'héllo'.encode()},
        {'direction': 'client', 'opcode': 2, 'payload': b'\x00\xff'},
        {'direction': 'server', 'opcode': 9, 'payload': b'hb'},
        {'direction': 'client', 'opcode': 10, 'payload': b'hb'},
        {'direction': 'server', 'opcode': 8, 'payload': (4000).to_bytes(2, 'big') + b'bye', 'close_code': 4000, 'close_reason': 'bye'},
    ]


def websocket_entry(document: dict) -> dict:
    """
    The only WebSocket entry of a HAR document.
    """

    entries = [item for item in document['log']['entries'] if '_webSocketMessages' in item]

    assert len(entries) == 1

    return entries[0]


def test_export_writes_messages_redacted_by_default(client: TestClient, workspace: dict) -> None:
    """
    A session's entry carries `_resourceType: websocket`, its messages as
    send/receive with opcodes (text as text, everything else base64) and
    a session summary; credentials are masked by the export policy.
    """

    seed_session(client, session_frames())

    response, document = exported(client)
    entry = websocket_entry(document)
    messages = entry['_webSocketMessages']

    assert response.headers['x-phantom-redacted'] == 'true' and TOKEN not in response.text
    assert entry['_resourceType'] == 'websocket' and entry['response']['status'] == 101
    assert entry['_phantom']['kind'] == 'websocket' and entry['_phantom']['websocket']['messages_written'] == 6
    assert [(item['type'], item['opcode']) for item in messages] == [
        ('send', 1), ('receive', 1), ('send', 2), ('receive', 9), ('send', 10), ('receive', 8),
    ]
    assert messages[1]['data'] == 'héllo' and messages[2]['data'] == base64.b64encode(b'\x00\xff').decode()
    assert messages[5]['_phantom']['close_code'] == 4000 and messages[0]['_phantom']['seq'] == 1
    assert isinstance(messages[0]['time'], float)


def test_round_trip_restores_the_session(client: TestClient, workspace: dict) -> None:
    """
    An unredacted export imported again gives the same
    session: kind, summary and every message with its payload.
    """

    set_policy(client, export={'mode': 'reveal'})
    flow_id = seed_session(client, session_frames())
    _response, document = exported(client)

    result = imported(client, document)
    copy = client.get(f'{API}/flows', params={'kind': 'websocket'}).json()[0]

    original = client.get(frames_url(flow_id)).json()['frames']
    restored = client.get(frames_url(copy['id'])).json()['frames']

    def shape(frames: list) -> list:
        """
        What must survive the round trip.
        """

        return [(item['seq'], item['direction'], item['opcode'], item['payload'], item['close_code'], item['close_reason']) for item in frames]

    assert result['imported'] == 1 and copy['kind'] == 'websocket'
    assert shape(restored) == shape(original)
    assert TOKEN in restored[0]['payload']['content']
    assert copy['websocket']['client_frames'] == 3 and copy['websocket']['server_frames'] == 3
    assert copy['websocket']['close_code'] == 4000 and copy['websocket']['closed_by'] == 'server'


def test_imports_chrome_style_entries_within_capture_limits(client: TestClient, workspace: dict) -> None:
    """
    A browser HAR (wss URL, text data, base64 binary, unknown items) is
    imported as a session; payloads keep the body limit and the session
    keeps at most `ws_max_frames` messages.
    """

    put_capture(client, max_body_bytes=1024, ws_max_frames=3)

    entry = {
        'startedDateTime':    '2026-11-20T10:00:00.000Z',
        'time':               5,
        '_resourceType':      'websocket',
        'request':            {'method': 'GET', 'url': 'wss://127.0.0.1/live', 'httpVersion': 'HTTP/1.1', 'headers': [{'name': 'Upgrade', 'value': 'websocket'}]},
        'response':           {'status': 101, 'httpVersion': 'HTTP/1.1', 'headers': [{'name': 'Upgrade', 'value': 'websocket'}], 'content': {'size': 0, 'mimeType': 'x-unknown'}},
        '_webSocketMessages': [
            {'type': 'send', 'time': 1764000000.5, 'opcode': 1, 'data': 'subscribe'},
            {'type': 'mystery', 'time': 1764000000.6, 'opcode': 1, 'data': 'skipped'},
            {'type': 'receive', 'time': 1764000000.7, 'opcode': 2, 'data': base64.b64encode(b'\x01' * 3000).decode()},
            {'type': 'receive', 'time': 1764000000.8, 'opcode': 1, 'data': 'update'},
            {'type': 'receive', 'time': 1764000000.9, 'opcode': 1, 'data': 'over the cap'},
        ],
    }

    assert imported(client, har(entry))['imported'] == 1

    flow = client.get(f'{API}/flows', params={'kind': 'websocket'}).json()[0]
    frames = client.get(frames_url(flow['id'])).json()['frames']

    assert flow['scheme'] == 'https' and flow['path'] == '/live' and flow['source'] == 'import'
    assert [(item['direction'], item['opcode']) for item in frames] == [('client', 'text'), ('server', 'binary'), ('server', 'text')]
    assert frames[1]['size'] == 3000 and frames[1]['truncated'] and frames[1]['payload']['bytes'] == 1024
    assert frames[0]['observed_at'].startswith('2025-11-24T')


def test_mcp_export_is_redacted_and_bounded(client: TestClient, workspace: dict) -> None:
    """
    The MCP export masks credentials and clips each message to
    `max_body_bytes`, flagging it.
    """

    seed_session(client, [*session_frames(), {'direction': 'server', 'opcode': 1, 'payload': b'z' * 5000}])

    result = tool(client, 'flow_export_har', max_body_bytes=100)
    messages = websocket_entry(result['har'])['_webSocketMessages']

    assert result['redacted'] is True and TOKEN not in json.dumps(result)
    assert len(messages[-1]['data']) == 100 and messages[-1]['_phantom']['clipped'] is True
