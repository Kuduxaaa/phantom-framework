"""
The frames REST API on stored sessions: keyset paging, filters, payload
search, single frames, the JSON lines export under the export redaction
policy, history `kind` filtering and workspace isolation.
"""

import json

from fastapi.testclient import TestClient

from tests.test_mcp_redaction import set_policy
from tests.websocket_support import API, TOKEN, frames_url, seed_session


def conversation() -> list:
    """
    A short session: JSON with a token, a binary frame, ping/pong, close.
    """

    return [
        {'direction': 'client', 'opcode': 1, 'payload': json.dumps({'op': 'auth', 'token': TOKEN}).encode()},
        {'direction': 'server', 'opcode': 1, 'payload': b'{"op":"welcome","user":"Alice"}'},
        {'direction': 'client', 'opcode': 2, 'payload': b'\x00\xff\x10'},
        {'direction': 'server', 'opcode': 9, 'payload': b'ping'},
        {'direction': 'client', 'opcode': 10, 'payload': b'ping'},
        {'direction': 'client', 'opcode': 8, 'payload': (1000).to_bytes(2, 'big') + b'done', 'close_code': 1000, 'close_reason': 'done'},
    ]


def test_paging_filters_and_search(client: TestClient, workspace: dict) -> None:
    """
    Pages follow `seq`; direction and opcode filters repeat; search is a
    case-insensitive payload substring; text payloads are UTF-8 and
    binary ones base64.
    """

    flow_id = seed_session(client, conversation())
    url = frames_url(flow_id)

    first = client.get(url, params={'limit': 4}).json()
    second = client.get(url, params={'limit': 4, 'after_seq': first['next_after_seq']}).json()

    assert [item['seq'] for item in first['frames']] == [1, 2, 3, 4] and first['next_after_seq'] == 4
    assert [item['seq'] for item in second['frames']] == [5, 6] and second['next_after_seq'] is None

    clients = client.get(url, params={'direction': 'client'}).json()['frames']
    controls = client.get(url, params=[('opcode', 'ping'), ('opcode', 'pong')]).json()['frames']
    found = client.get(url, params={'search': 'ALICE'}).json()['frames']

    assert [item['seq'] for item in clients] == [1, 3, 5, 6]
    assert [item['opcode'] for item in controls] == ['ping', 'pong']
    assert [item['seq'] for item in found] == [2]
    assert client.get(url, params={'search': '100%_'}).json()['frames'] == []

    binary = first['frames'][2]

    assert binary['opcode'] == 'binary' and binary['payload'] == {'encoding': 'base64', 'content': 'AP8Q', 'kind': 'binary', 'bytes': 3, 'clipped': False}
    assert client.get(url, params={'opcode': 'continuation'}).status_code == 422
    assert client.get(url, params={'limit': 0}).status_code == 422


def test_frame_read_and_long_payload_preview(client: TestClient, workspace: dict) -> None:
    """
    A list shows the first 4 KiB of a payload (`clipped`); one frame
    returns all of it, the REST API as stored (unredacted, like flow
    detail).
    """

    long = ('x' * 5000).encode()
    flow_id = seed_session(client, [*conversation(), {'direction': 'server', 'opcode': 1, 'payload': long}])
    url = frames_url(flow_id)

    listed = client.get(url).json()['frames'][-1]['payload']
    single = client.get(f'{url}/7').json()
    close = client.get(f'{url}/6').json()

    assert listed['clipped'] and len(listed['content']) == 4096 and listed['bytes'] == 5000
    assert not single['payload']['clipped'] and single['payload']['content'] == 'x' * 5000
    assert TOKEN in client.get(f'{url}/1').json()['payload']['content']
    assert close['close_code'] == 1000 and close['close_reason'] == 'done'
    assert client.get(f'{url}/99').status_code == 404
    assert client.get(f'{url}/0').status_code == 422


def test_export_follows_the_export_redaction_policy(client: TestClient, workspace: dict) -> None:
    """
    JSON lines export: masked by default (JSON field by field), refused
    unmasked under `redact`, a choice required under `ask`, and as stored
    when the user chooses to reveal.
    """

    flow_id = seed_session(client, conversation())
    url = f'{frames_url(flow_id)}/export.jsonl'

    masked = client.get(url)
    lines = [json.loads(line) for line in masked.text.splitlines()]

    assert masked.status_code == 200 and masked.headers['x-phantom-redacted'] == 'true'
    assert 'attachment' in masked.headers['content-disposition'] and masked.headers['x-content-type-options'] == 'nosniff'
    assert len(lines) == 6 and lines[0]['seq'] == 1 and lines[0]['encoding'] == 'utf-8'
    assert TOKEN not in masked.text and json.loads(lines[0]['payload'])['op'] == 'auth'
    assert lines[2]['encoding'] == 'base64' and lines[5]['close_code'] == 1000

    assert client.get(url, params={'reveal': 'true'}).status_code == 403

    set_policy(client, export={'mode': 'ask'})

    assert client.get(url).status_code == 409

    revealed = client.get(url, params={'reveal': 'true'})

    assert revealed.headers['x-phantom-redacted'] == 'false' and TOKEN in revealed.text

    filtered = client.get(url, params={'reveal': 'false', 'direction': 'server'})

    assert [json.loads(line)['seq'] for line in filtered.text.splitlines()] == [2, 4]


def test_history_kind_filter_and_session_summary(client: TestClient, workspace: dict) -> None:
    """
    `kind=websocket` lists sessions only, each with its summary; `kind=http`
    leaves them out.
    """

    flow_id = seed_session(client, conversation())
    replay = client.post(f'{API}/replay', json={'method': 'GET', 'url': 'http://127.0.0.1:9/'})

    assert replay.status_code == 200 and replay.json()['kind'] == 'http'

    sessions = client.get(f'{API}/flows', params={'kind': 'websocket'}).json()
    plain = client.get(f'{API}/flows', params={'kind': 'http'}).json()

    assert [item['id'] for item in sessions] == [flow_id]
    assert sessions[0]['websocket']['client_frames'] == 4 and sessions[0]['websocket']['server_frames'] == 2
    assert flow_id not in [item['id'] for item in plain] and plain[0]['websocket'] is None
    assert client.get(f'{API}/flows', params={'kind': 'grpc'}).status_code == 422


def test_frames_need_a_session(client: TestClient, workspace: dict) -> None:
    """
    An HTTP flow and an unknown flow are all 404.
    """

    flow_id = seed_session(client, conversation())
    http = client.post(f'{API}/replay', json={'method': 'GET', 'url': 'http://127.0.0.1:9/'}).json()

    assert client.get(frames_url(flow_id)).status_code == 200

    for url in (
        frames_url(http['id']),
        frames_url(999_999),
    ):
        assert client.get(url).status_code == 404, url
