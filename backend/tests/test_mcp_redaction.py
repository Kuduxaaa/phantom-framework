"""
MCP redaction tests: agents receive captured data through the user's
redaction policy, cannot read raw secrets unless the user allows it, and
cannot change the policy through any MCP path.

Traffic is captured by the real proxy from a local echo server that
reflects the request it received, so secrets appear in headers, the URL,
the request body and the response body.
"""

import base64
import json

from concurrent.futures import ThreadPoolExecutor
from typing import Any, Dict

import pytest

from fastapi.testclient import TestClient

from app.config import Settings
from app.core.redaction import redact_data
from tests.annotations_support import seed_flows
from tests.test_mcp import call, tool, tool_error
from tests.test_proxy_intercept import EchoServer, browse, echo, pool, wait_until  # noqa: F401


JWT = 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c'

COOKIE = 'c00kie-s3cret-value'

PASSWORD = 'hunter2-Pa55word'

QUERY_TOKEN = 'qtok-778899aabb'

SECRETS = (JWT, COOKIE, PASSWORD, QUERY_TOKEN)

DEFAULTS = {'mcp': {'mode': 'redact', 'allow_reveal_argument': False}, 'export': {'mode': 'redact'}}


def leaks(result: Any) -> list:
    """
    The secrets present anywhere in a tool result.
    """

    text = json.dumps(result, ensure_ascii=False)

    return [secret for secret in SECRETS if secret in text]


def capture(client: TestClient, workspace: dict, echo: EchoServer, settings: Settings, pool: ThreadPoolExecutor) -> Dict[str, Any]:
    """
    Send one credential-carrying request through the proxy started over MCP.

    Returns:
        The flow summary as listed by flow_list.
    """

    tool(client, 'proxy_start')

    response = browse(
        pool, settings, 'POST', f'{echo.url}/login?user=alice&access_token={QUERY_TOKEN}',
        headers = {'Authorization': f'Bearer {JWT}', 'Cookie': f'sid={COOKIE}; theme=dark', 'Content-Type': 'application/json'},
        content = json.dumps({'user': 'alice', 'password': PASSWORD}).encode(),
    ).result(timeout=30)

    assert response.status_code == 200

    page = wait_until(lambda: (lambda result: result if result['flows'] else None)(
        tool(client, 'flow_list')
    ))

    return page


def set_policy(client: TestClient, **policy: Any) -> Dict[str, Any]:
    """
    Change the redaction policy as the user does, through the REST route.
    """

    response = client.put('/api/v1/settings/redaction', json=policy)

    assert response.status_code == 200, response.text

    return response.json()


def test_mcp_client_cannot_read_raw_secrets_or_change_the_policy(
    client:   TestClient,
    workspace:    dict,
    echo:     EchoServer,
    settings: Settings,
    pool:     ThreadPoolExecutor,
) -> None:
    """
    With the default policy no tool result carries a captured secret, the
    reveal argument is denied, the policy cannot be reached through any
    tool or a replay to the workstation, and the stored data is untouched.
    """

    page = capture(client, workspace, echo, settings, pool)
    flow_id = page['flows'][0]['id']

    assert page['redacted'] is True
    assert leaks(page) == []
    assert page['flows'][0]['query'].startswith('user=alice&access_token=••••••••')

    detail = tool(client, 'flow_get', flow_id=flow_id)
    headers = dict(detail['request_headers'])

    assert detail['redacted'] is True
    assert leaks(detail) == []
    assert headers['Authorization'] == f'Bearer •••••••• (Bearer, {len(JWT)} chars)'
    assert headers['Cookie'].startswith('sid=••••••••') and 'theme=' in headers['Cookie']
    assert json.loads(detail['request_body']['content'])['user'] == 'alice'

    for part in ('request', 'response'):
        body = tool(client, 'flow_body', flow_id=flow_id, part=part)

        assert body['redacted'] is True
        assert leaks(base64.b64decode(body['data']).decode('utf-8')) == []

    denied = tool_error(client, 'flow_get', flow_id=flow_id, reveal_secrets=True)

    assert denied['code'] == 'permission_denied'
    assert 'reveal' in denied['message']
    assert tool_error(client, 'flow_body', flow_id=flow_id, part='request', reveal_secrets=True)['code'] == 'permission_denied'

    is_error, result = call(client, 'flow_replay', method='PUT', url='http://127.0.0.1:8000/api/v1/settings/redaction', body='{"mcp":{"mode":"reveal"}}')

    assert is_error and result['error']['code'] == 'permission_denied'

    names = {item.name for item in client.app.state.mcp._tool_manager.list_tools()}

    assert not [name for name in names if 'redaction' in name or name.startswith('settings')]
    assert client.get('/api/v1/settings/redaction').json() == DEFAULTS

    stored = client.get(f'/api/v1/flows/{flow_id}').json()

    assert dict(stored['request_headers'])['Authorization'] == f'Bearer {JWT}'

    tool(client, 'proxy_stop')


def test_user_policy_allows_reveal_argument_or_full_reveal(
    client:   TestClient,
    workspace:    dict,
    echo:     EchoServer,
    settings: Settings,
    pool:     ThreadPoolExecutor,
) -> None:
    """
    Once the user allows the argument, `reveal_secrets` returns the stored
    values for that call only; in reveal mode everything is returned as is.
    """

    flow_id = capture(client, workspace, echo, settings, pool)['flows'][0]['id']

    set_policy(client, mcp={'mode': 'redact', 'allow_reveal_argument': True})

    revealed = tool(client, 'flow_get', flow_id=flow_id, reveal_secrets=True)

    assert revealed['redacted'] is False
    assert dict(revealed['request_headers'])['Authorization'] == f'Bearer {JWT}'
    assert leaks(tool(client, 'flow_get', flow_id=flow_id)) == []

    set_policy(client, mcp={'mode': 'reveal', 'allow_reveal_argument': False})

    listed = tool(client, 'flow_list')

    assert listed['redacted'] is False
    assert QUERY_TOKEN in listed['flows'][0]['query']
    assert PASSWORD in tool(client, 'flow_get', flow_id=flow_id)['request_body']['content']

    tool(client, 'proxy_stop')


def test_replay_from_flow_sends_the_stored_credentials(
    client:   TestClient,
    workspace:    dict,
    echo:     EchoServer,
    settings: Settings,
    pool:     ThreadPoolExecutor,
) -> None:
    """
    A replay copied from a redacted flow sends the original credentials
    when it names the flow, and the recorded result is redacted again. The
    stored credentials go only to the flow's own host.
    """

    flow_id = capture(client, workspace, echo, settings, pool)['flows'][0]['id']
    detail = tool(client, 'flow_get', flow_id=flow_id)

    replayed = tool(
        client, 'flow_replay',
        method       = 'POST',
        url          = f'{echo.url}/again',
        headers      = detail['request_headers'],
        body         = detail['request_body']['content'],
        from_flow_id = flow_id,
    )

    sent = echo.received[-1]
    sent_headers = {name.lower(): value for name, value in sent['headers']}

    assert sent_headers['authorization'] == f'Bearer {JWT}'
    assert sent_headers['cookie'] == f'sid={COOKIE}; theme=dark'
    assert PASSWORD in sent['body']
    assert replayed['redacted'] is True
    assert leaks(replayed) == []

    count = len(echo.received)
    refused = tool_error(client, 'flow_replay', method='GET', url=f'{echo.url}/plain', headers=detail['request_headers'])

    assert refused['code'] == 'invalid_value'
    assert 'headers.Authorization' in refused['details']['fields']
    assert len(echo.received) == count

    elsewhere = echo.url.replace('127.0.0.1', 'localhost')
    moved = tool_error(
        client, 'flow_replay',
        method       = 'POST',
        url          = f'{elsewhere}/again',
        headers      = detail['request_headers'],
        body         = detail['request_body']['content'],
        from_flow_id = flow_id,
    )

    assert moved['code'] == 'permission_denied'
    assert moved['details']['reason'] == 'credentials_bound_to_host'
    assert len(echo.received) == count

    client.patch('/api/v1/workspace', json={'scope_enabled': False})
    tool(client, 'flow_replay', method='GET', url=f'{elsewhere}/own', headers=[['Authorization', 'Bearer mine']], from_flow_id=flow_id)

    assert dict(echo.received[-1]['headers'])['Authorization'] == 'Bearer mine'

    tool(client, 'proxy_stop')


def test_held_message_is_redacted_and_forward_restores_it(
    client:   TestClient,
    workspace:    dict,
    echo:     EchoServer,
    settings: Settings,
    pool:     ThreadPoolExecutor,
) -> None:
    """
    A held request is shown redacted, including its editable raw body, and
    forwarding the masked headers and body unchanged sends the originals.
    """

    tool(client, 'proxy_start')
    tool(client, 'intercept_update', enabled=True)

    pending = browse(
        pool, settings, 'POST', f'{echo.url}/hold?access_token={QUERY_TOKEN}',
        headers = {'Authorization': f'Bearer {JWT}', 'Content-Type': 'application/x-www-form-urlencoded'},
        content = f'user=alice&password={PASSWORD}'.encode(),
    )

    item = wait_until(lambda: (tool(client, 'intercept_list') or [None])[0])

    assert leaks(item) == []
    assert leaks(tool(client, 'intercept_get')) == []
    assert tool_error(client, 'intercept_get_item', item_id=item['id'], reveal_secrets=True)['code'] == 'permission_denied'

    detail = tool(client, 'intercept_get_item', item_id=item['id'])

    assert detail['redacted'] is True
    assert leaks(detail) == []

    headers = [pair for pair in detail['headers'] if pair[0].lower() != 'x-added'] + [['X-Added', 'by-agent']]

    released = tool(client, 'intercept_forward', item_id=item['id'], headers=headers, body=detail['raw_body']['content'])

    assert released['decision'] == 'forward'
    assert pending.result(timeout=30).status_code == 200

    sent = echo.received[-1]
    sent_headers = {name.lower(): value for name, value in sent['headers']}

    assert sent_headers['authorization'] == f'Bearer {JWT}'
    assert sent_headers['x-added'] == 'by-agent'
    assert sent['body'] == f'user=alice&password={PASSWORD}'

    tool(client, 'intercept_update', enabled=False)
    tool(client, 'proxy_stop')


def test_findings_and_scans_are_redacted_for_agents_only(client: TestClient, workspace: dict) -> None:
    """
    Finding PoC, URL and evidence are masked in MCP results while the REST
    API (masked by the interface itself) returns them as stored.
    """

    target = tool(client, 'target_create', identifier='127.0.0.1')

    finding = tool(
        client, 'finding_create',
        target_id    = target['id'],
        title        = 'Token in URL',
        affected_url = f'http://127.0.0.1/cb?access_token={QUERY_TOKEN}',
        poc          = f'curl -H "Authorization: Bearer {JWT}" http://127.0.0.1/',
    )

    assert leaks(finding) == []
    assert leaks(tool(client, 'finding_get', finding_id=finding['id'])) == []
    assert leaks(tool(client, 'finding_list')) == []
    assert tool_error(client, 'finding_get', finding_id=finding['id'], reveal_secrets=True)['code'] == 'permission_denied'

    rest = client.get(f'/api/v1/findings/{finding["id"]}').json()

    assert JWT in rest['poc'] and QUERY_TOKEN in rest['affected_url']

    scan = tool(
        client, 'scan_start',
        target_id = target['id'],
        url       = 'http://127.0.0.1:9/',
        config    = {'engines': ['crawler'], 'crawl': {'depth': 0, 'max_pages': 1}, 'http': {'headers': {'Authorization': f'Bearer {JWT}'}}},
    )

    assert leaks(scan) == []
    assert scan['config']['http']['headers']['Authorization'].startswith('Bearer ••••••••')
    assert leaks(tool(client, 'scan_list')) == []
    assert leaks(tool(client, 'scan_get', scan_id=scan['id'])) == []
    assert tool(client, 'scan_logs', scan_id=scan['id'])['redacted'] is True


def test_a_configured_header_is_masked_whatever_its_name(client: TestClient, workspace: dict) -> None:
    """
    A header added to a scan is often a gateway key under a name that says
    nothing. Agents see that it is set, not its value; the user's own
    interface and an agent the user lets see values get it as stored.
    """

    value = 'blue-green-42'
    target = tool(client, 'target_create', identifier='127.0.0.1')

    scan = tool(
        client, 'scan_start',
        target_id = target['id'],
        url       = 'http://127.0.0.1:9/',
        config    = {'engines': ['crawler'], 'crawl': {'depth': 0, 'max_pages': 1}, 'http': {'headers': {'X-Team-Key': value}}},
    )

    for seen in (scan, tool(client, 'scan_get', scan_id=scan['id']), tool(client, 'scan_list')):
        text = json.dumps(seen)

        assert 'X-Team-Key' in text
        assert value not in text

    assert client.get(f'/api/v1/scans/{scan["id"]}').json()['config']['http']['headers'] == {'X-Team-Key': value}

    set_policy(client, mcp={'mode': 'reveal', 'allow_reveal_argument': False})

    assert tool(client, 'scan_get', scan_id=scan['id'])['config']['http']['headers'] == {'X-Team-Key': value}


def test_a_scan_event_leaves_without_its_configured_headers() -> None:
    """
    Webhooks and chat messages carry the scan inside an event.
    """

    data = {'id': 1, 'config': {'http': {'headers': {'X-Team-Key': 'blue-green-42', 'Authorization': f'Bearer {JWT}'}, 'timeout': 5}}}
    http = redact_data(data)['config']['http']

    assert 'blue-green-42' not in json.dumps(http)
    assert http['headers']['Authorization'].startswith('Bearer ••••••••')
    assert http['timeout'] == 5
    assert data['config']['http']['headers']['X-Team-Key'] == 'blue-green-42'


@pytest.mark.parametrize('url', [
    'http://localhost:8000/api/v1/settings/redaction',
    'http://127.0.0.1:3000/api/v1/mcp',
    'http://[::1]:8000/mcp',
])
def test_replay_to_the_workstation_control_plane_is_refused(client: TestClient, workspace: dict, url: str) -> None:
    """
    Settings and MCP endpoints on loopback cannot be targeted by replays.
    """

    assert tool_error(client, 'flow_replay', method='GET', url=url)['code'] == 'permission_denied'


def test_mcp_redaction_with_unreadable_body_coding(client: TestClient, workspace: dict) -> None:
    stored = b'unreadable stored bytes'
    flow_id = seed_flows(client, [{
        'response_headers': [['Content-Type', 'text/plain'], ['Content-Encoding', 'gzip']],
        'response_body': stored,
        'response_size': len(stored),
    }])[0]

    view = tool(client, 'flow_get', flow_id=flow_id)['response_body']
    assert view['content'] == '' and view['omitted'] == 'undecodable_body'
    assert view['size'] == len(stored)
    for decoded in (False, True):
        error = tool_error(client, 'flow_body', flow_id=flow_id, part='response', decoded=decoded)
        assert error['code'] == 'permission_denied'

    set_policy(client, mcp={'mode': 'reveal'})
    shown = tool(client, 'flow_get', flow_id=flow_id)['response_body']
    assert shown['content'].encode() == stored
    raw = tool(client, 'flow_body', flow_id=flow_id, part='response', decoded=True)
    assert base64.b64decode(raw['data']) == stored
