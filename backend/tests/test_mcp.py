"""
MCP tests: the tool set, the HTTP endpoint and its guards, and the tools
driving the live workstation end to end.

Tool calls go through the mounted Streamable HTTP endpoint (`/mcp`) of the
running test application, the same path a real MCP client uses, so the
tools act on the same container, proxy and intercept queue as the REST API
the tests compare them with.
"""

import base64
import json

from concurrent.futures import ThreadPoolExecutor
from typing import Any, Dict, List, Optional, Tuple

import pytest

from fastapi.testclient import TestClient
from mcp import Client
from sqlalchemy import select

from app.config import Settings
from app.models.agent import AgentAudit
from app.services.finding_service import FindingService
from tests.agent_support import bearer, default_token
from tests.test_api import VALID_TEMPLATE
from tests.test_proxy_intercept import EchoServer, browse, echo, pool, wait_until  # noqa: F401


HEADERS = {
    'Accept':       'application/json, text/event-stream',
    'Content-Type': 'application/json',
}

EXPECTED_TOOLS = {
    'system_info',
    'browser_act', 'browser_evidence', 'browser_open', 'browser_prove', 'browser_read', 'browser_sessions', 'browser_steps',
    'callback_create', 'callback_get',
    'jwt_check',
    'observation_list', 'observation_record',
    'cve_recent',
    'recon_cancel', 'recon_finding', 'recon_get', 'recon_list', 'recon_start',
    'access_check_preview', 'access_check_run', 'access_check_list', 'access_check_get', 'access_check_cancel', 'access_check_finding',
    'engagement_get', 'engagement_decisions', 'scope_entries', 'scope_exclude', 'scope_entry_remove', 'sequencer_analyze', 'collection_list', 'collection_get', 'collection_create', 'collection_add', 'collection_import_openapi', 'collection_import_postman', 'collection_import_graphql', 'session_profile_list', 'session_profile_check',
 'workspace_get', 'workspace_update',
    'target_list', 'target_get', 'target_create', 'target_update', 'target_delete',
    'finding_list', 'finding_get', 'finding_create', 'finding_update', 'finding_batch_update', 'finding_history', 'finding_duplicates', 'finding_request_link', 'finding_delete',
    'engine_list', 'scan_list', 'scan_start', 'scan_get', 'scan_logs', 'scan_research', 'scan_steer', 'scan_pause', 'scan_resume', 'scan_cancel', 'scan_delete',
    'autopilot_start', 'autopilot_list', 'autopilot_get', 'autopilot_redirect', 'autopilot_pause', 'autopilot_resume', 'autopilot_stop', 'autopilot_delete',
    'plan_playbooks', 'plan_from_playbook', 'plan_from_sinks', 'plan_from_findings', 'plan_commit', 'plan_replan', 'plan_list', 'plan_get', 'plan_frontier', 'plan_dispatch', 'plan_attack_paths', 'plan_capacity', 'plan_progress', 'plan_coverage', 'plan_advance', 'plan_record_fact', 'plan_revoke_fact',
    'sandbox_tool', 'sandbox_run', 'sandbox_read', 'sandbox_write', 'sandbox_edit', 'sandbox_glob', 'sandbox_grep', 'sandbox_reset',
    'web_fetch', 'web_search',
    'signature_list', 'signature_get', 'signature_validate', 'signature_create',
    'signature_update', 'signature_set_active', 'signature_delete',
    'proxy_status', 'proxy_start', 'proxy_stop', 
    'proxy_settings_get', 'proxy_settings_update', 'proxy_ca_certificate',
    'flow_list', 'flow_hosts', 'flow_get', 'flow_body', 'flow_replay', 'flow_clear', 'flow_delete', 'flow_export_har', 'flow_import_har',
    'ws_frames_list', 'ws_frame_get',
    'proxy_capture_get', 'proxy_retention_get', 'flow_stats', 'flow_prune', 'flow_prune_apply',
    'intercept_get', 'intercept_update', 'intercept_list', 'intercept_get_item',
    'intercept_forward', 'intercept_drop', 'intercept_release_all',
    'intercept_rules_get', 'intercept_rules_set', 'intercept_rules_test', 'match_replace_get', 'match_replace_test',
    'payload_collection_list', 'payload_collection_get', 'payload_categories', 'payload_collection_create',
    'payload_collection_update', 'payload_collection_duplicate', 'payload_collection_archive',
    'payload_collection_delete', 'payload_items_list', 'payload_items_append', 'payload_items_update',
    'payload_items_delete', 'payload_items_normalize', 'payload_import_preview', 'payload_import',
    'payload_export',
    'attack_create', 'attack_estimate', 'attack_start', 'attack_pause', 'attack_cancel', 'attack_get',
    'attack_results', 'attack_result_get',
    'repeater_tab_list', 'repeater_tab_get', 'repeater_tab_create', 'repeater_tab_update',
    'repeater_send', 'repeater_sends_list', 'repeater_send_get',
    'tag_list', 'tag_create', 'tag_update', 'tag_delete',
    'annotation_get', 'annotation_set', 'annotation_batch',
    'view_list', 'view_create', 'view_update', 'view_delete',
    'note_list', 'note_get', 'note_create', 'note_update', 'note_backlinks', 'note_graph',
    'note_folder_list', 'note_templates',
    'file_list', 'file_get', 'file_create', 'file_update', 'file_delete', 'file_read', 'file_write', 'file_revisions',
    'file_attachments', 'file_attach', 'file_detach',
    'file_folder_list', 'file_folder_create', 'file_stats',
    'report_templates', 'report_list', 'report_get', 'report_create', 'report_section_add', 'report_section_update', 'report_section_revisions',
    'report_comment_add', 'report_validate', 'report_render', 'report_status', 'report_export',
    'comparison_list', 'comparison_get', 'comparison_create',
    'asset_list', 'asset_search', 'asset_get', 'asset_create', 'asset_graph', 'asset_sync', 'asset_import_preview',
    'bridge_inbox', 'bridge_reply', 'task_claim', 'task_update', 'workspace_context_get',
    'ui_open', 'ui_highlight', 'ui_select', 'ui_navigate',
    'skill_list', 'skill_get', 'skill_suggest',
    'workflow_list', 'workflow_options', 'workflow_create', 'workflow_update',
}


DEFAULT = 'default'


def rpc(
    client:    TestClient,
    method:    str,
    params:    Optional[dict] = None,
    path:      str = '/mcp',
    token:     Optional[str] = DEFAULT,
    **headers: str,
) -> Any:
    """
    Send one JSON-RPC request to the MCP endpoint.

    Args:
        client: Application client.
        method: JSON-RPC method.
        params: Request parameters.
        path: Endpoint path.
        token: Bearer token: the application's Full research token by
            default, None to send no Authorization header.
        **headers: Extra HTTP headers.

    Returns:
        The httpx response.
    """

    message = {'jsonrpc': '2.0', 'id': 1, 'method': method, 'params': params or {}}
    credential = default_token(client) if token == DEFAULT else token
    auth = bearer(credential) if credential else {}

    return client.post(path, headers={**HEADERS, **auth, **headers}, json=message)


def call(client: TestClient, name: str, /, **arguments: Any) -> Tuple[bool, Any]:
    """
    Call a tool over the HTTP endpoint.

    Args:
        client: Application client.
        name: Tool name.
        **arguments: Tool arguments.

    Returns:
        (is_error, decoded JSON result).
    """

    response = rpc(client, 'tools/call', {'name': name, 'arguments': arguments})

    assert response.status_code == 200, response.text

    result = response.json()['result']

    return bool(result.get('isError')), json.loads(result['content'][0]['text'])


def tool(client: TestClient, name: str, /, **arguments: Any) -> Any:
    """
    Call a tool that must succeed.

    Returns:
        Decoded JSON result.
    """

    is_error, result = call(client, name, **arguments)

    assert not is_error, result

    return result


def tool_error(client: TestClient, name: str, /, **arguments: Any) -> Dict[str, Any]:
    """
    Call a tool that must fail.

    Returns:
        The error object {code, message, details}.
    """

    is_error, result = call(client, name, **arguments)

    assert is_error, result

    return result['error']


def test_lists_every_tool_with_schema_and_hints(client: TestClient) -> None:
    """
    An MCP client sees the full tool set, each with a description, an input
    schema and read-only / destructive hints.
    """

    async def listing() -> List[Any]:
        """
        List tools through the SDK client connected in-process.
        """

        async with Client(client.app.state.mcp) as session:
            return (await session.list_tools()).tools

    tools = {item.name: item for item in client.portal.call(listing)}

    assert set(tools) == EXPECTED_TOOLS

    for item in tools.values():
        assert item.description and item.input_schema['type'] == 'object'

    assert tools['flow_list'].annotations.read_only_hint is True
    assert tools['flow_delete'].annotations.destructive_hint is True
    assert tools['target_create'].input_schema['required'] == ['identifier']

    for name in ('scope_exclude', 'workspace_update'):
        text = tools[name].description.lower()
        assert 'add, include or allow' in text and 'opposite' in text


def test_http_endpoint_handshake_and_origin_guard(client: TestClient) -> None:
    """
    Local MCP clients (no Origin) can use both endpoint paths; other
    websites, cross-site browser requests and unknown hosts are refused.
    """

    initialize = {
        'protocolVersion': '2025-06-18',
        'capabilities':    {},
        'clientInfo':      {'name': 'pytest', 'version': '1'},
    }

    for path in ('/mcp', '/api/v1/mcp'):
        response = rpc(client, 'initialize', initialize, path=path)

        assert response.status_code == 200
        assert response.json()['result']['serverInfo']['name'] == 'phantom'
        assert 'workspace' in response.json()['result']['instructions']

    assert rpc(client, 'tools/list', Origin='http://127.0.0.1:5173').status_code == 200

    foreign = rpc(client, 'tools/list', Origin='https://attacker.example')

    assert foreign.status_code == 403
    assert foreign.json()['error']['code'] == 'forbidden_origin'
    assert rpc(client, 'tools/list', **{'Sec-Fetch-Site': 'cross-site'}).status_code == 403
    assert client.get('/mcp', headers={'Origin': 'https://attacker.example'}).status_code == 403
    assert rpc(client, 'tools/list', Host='attacker.example').status_code == 400

    form = client.post('/mcp', content=b'x=1', headers={'Content-Type': 'application/x-www-form-urlencoded', **bearer(default_token(client))})

    assert form.status_code == 400
    assert client.post('/mcp', content=b'x=1', headers={'Content-Type': 'application/x-www-form-urlencoded'}).status_code == 401


def test_workspace_target_finding_workflow_matches_rest(client: TestClient) -> None:
    """
    Targets and findings created through MCP are the same records
    the REST API (and so the interface) serves; an agent narrows scope but
    never widens it.
    """

    client.patch('/api/v1/workspace', json={'scope_enabled': True, 'scope_rules': {'in': ['127.0.0.1', 'localhost'], 'out': []}})
    workspace = tool(client, 'workspace_get')

    assert workspace['scope_rules'] == {'in': ['127.0.0.1', 'localhost'], 'out': [], 'in_urls': [], 'out_urls': []}

    assert tool(client, 'workspace_update', scope_out=['localhost'])['scope_rules']['out'] == ['localhost']
    assert tool_error(client, 'workspace_update', scope_out=[])['code'] == 'permission_denied'
    assert tool_error(client, 'workspace_update', scope_in=['127.0.0.1', 'localhost', 'lab.test'])['details']['added_in'] == ['lab.test']

    updated = tool(client, 'workspace_update', name='Lab')

    assert updated['scope_rules'] == {'in': ['127.0.0.1', 'localhost'], 'out': ['localhost'], 'in_urls': [], 'out_urls': []}
    assert tool(client, 'workspace_get')['name'] == 'Lab'

    target = tool(client, 'target_create', identifier='http://127.0.0.1:8000/login')

    assert target['identifier'] == '127.0.0.1'
    assert tool(client, 'target_get', target_id=target['id'])['id'] == target['id']
    assert tool(client, 'target_update', target_id=target['id'], tech_stack=['nginx'])['tech_stack'] == ['nginx']
    assert tool_error(client, 'target_create', identifier='127.0.0.1')['code'] == 'conflict'

    finding = tool(
        client, 'finding_create',
        target_id    = target['id'],
        title        = 'Reflected XSS',
        severity     = 'high',
        severity_rationale = 'Runs script in the session of whoever opens the link.',
        affected_url = 'http://127.0.0.1/search?q=x',
    )

    assert finding['status'] == 'new'
    assert finding['severity_rationale'].startswith('Runs script')
    assert finding['target_identifier'] == '127.0.0.1'

    listed = tool(client, 'finding_list', severity=['high'], status=['new'])

    assert [item['id'] for item in listed] == [finding['id']]
    assert listed[0]['severity'] == 'high' and listed[0]['affected_url'] == 'http://127.0.0.1/search?q=x'
    assert 'summary' in listed[0] and 'poc' not in listed[0] and 'evidence' not in listed[0]
    assert tool(client, 'finding_list', severity=['low']) == []

    reported = tool(client, 'finding_update', finding_id=finding['id'], status='reported', poc='curl ...')

    assert reported['reported_at'] is not None

    rest = client.get(f'/api/v1/findings/{finding["id"]}').json()

    assert {**rest, 'redacted': True} == tool(client, 'finding_get', finding_id=finding['id'])
    assert rest['status'] == 'reported'
    assert rest['poc'] == 'curl ...'

    assert tool(client, 'finding_delete', finding_id=finding['id']) == {'deleted': finding['id']}
    assert tool(client, 'target_delete', target_id=target['id']) == {'deleted': target['id']}


def test_scope_violations_are_clear_tool_errors(client: TestClient, workspace: dict) -> None:
    """
    Out-of-scope targets, scans and replays are refused with the API's
    error code and a message naming the host and the workspace.
    """

    error = tool_error(client, 'target_create', identifier='evil.example')

    assert error['code'] == 'out_of_scope'
    assert error['message'] .startswith('evil.example is outside the scope.')

    target = tool(client, 'target_create', identifier='127.0.0.1')

    assert tool_error(client, 'scan_start', target_id=target['id'], url='http://evil.example/')['code'] == 'out_of_scope'
    assert tool_error(client, 'flow_replay', method='GET', url='http://evil.example/')['code'] == 'out_of_scope'
    assert client.get('/api/v1/scans').json() == []

    invalid = tool_error(client, 'workspace_update', scope_in=['not a host'])

    assert invalid['code'] == 'invalid_value'
    assert invalid['details'][0]['field'] == 'in.0'


def test_proxy_settings_and_intercept_share_live_state(client: TestClient, workspace: dict, settings: Settings) -> None:
    """
    Proxy settings and the intercept switch read and written through MCP
    are the runtime state the REST API reports.
    """

    assert tool(client, 'proxy_settings_get') == client.get('/api/v1/proxy/settings').json()
    assert tool(client, 'system_info')['proxy'] == client.get('/api/v1/proxy/status').json()

    state = tool(client, 'intercept_get')

    assert state == client.get('/api/v1/proxy/intercept').json()
    assert state['enabled'] is False

    updated = tool(client, 'intercept_update', enabled=True, responses=True)

    assert updated['enabled'] is True
    assert updated['responses'] is True
    assert client.get('/api/v1/proxy/intercept').json()['enabled'] is True
    assert client.get('/api/v1/proxy/status').json()['intercepting'] is True
    assert tool(client, 'intercept_list') == []
    assert tool_error(client, 'intercept_get_item', item_id=1)['code'] == 'not_found'

    certificate = tool(client, 'proxy_ca_certificate', include_pem=True)

    assert certificate['pem'] == client.get('/api/v1/proxy/ca.pem').text
    assert 'PRIVATE' not in certificate['pem']
    assert certificate['download_url'] == client.get('/api/v1/proxy/status').json()['ca_cert_url']

    status = tool(client, 'proxy_start')

    assert status['running'] is True
    assert status['bind_port'] == settings.PROXY_PORT
    assert client.get('/api/v1/proxy/status').json()['running'] is True
    assert tool(client, 'proxy_stop')['running'] is False


def test_recorded_flow_list_detail_body_and_clear(
    client:   TestClient,
    workspace:    dict,
    echo:     EchoServer,
    settings: Settings,
    pool:     ThreadPoolExecutor,
) -> None:
    """
    Traffic captured by the proxy started through MCP is listed, inspected
    and downloaded through MCP.
    """

    tool(client, 'proxy_start')

    response = browse(pool, settings, 'POST', f'{echo.url}/submit?x=1', content=b'  payload  ').result(timeout=30)

    assert response.status_code == 200

    page = wait_until(lambda: (lambda result: result if result['flows'] else None)(
        tool(client, 'flow_list')
    ))

    flow = page['flows'][0]

    assert page['next_before_id'] is None
    assert flow['method'] == 'POST'
    assert flow['path'] == '/submit'
    assert flow['in_scope'] is True
    assert tool(client, 'flow_list', method='GET')['flows'] == []
    assert tool(client, 'flow_list', status_class=2, search='submit')['flows'][0]['id'] == flow['id']
    assert tool(client, 'flow_hosts') == [{'host': '127.0.0.1', 'in_scope': True, 'count': 1, 'in_scope_count': 1}]

    detail = tool(client, 'flow_get', flow_id=flow['id'])

    assert detail['request_body']['content'] == '  payload  '
    assert detail['response_body']['clipped'] is False
    assert json.loads(detail['response_body']['content'])['body'] == '  payload  '

    clipped = tool(client, 'flow_get', flow_id=flow['id'], max_body_chars=5)

    assert clipped['response_body']['clipped'] is True
    assert len(clipped['response_body']['content']) == 5

    rest = client.get(f'/api/v1/flows/{flow["id"]}/body/response').content
    first = tool(client, 'flow_body', flow_id=flow['id'], part='response', max_bytes=10)
    rest_of = tool(client, 'flow_body', flow_id=flow['id'], part='response', offset=10)

    assert first['total_bytes'] == len(rest)
    assert first['more'] is True
    assert rest_of['more'] is False
    assert base64.b64decode(first['data']) + base64.b64decode(rest_of['data']) == rest

    replayed = tool(client, 'flow_replay', method='PUT', url=f'{echo.url}/again', body='\n body \n')

    assert replayed['source'] == 'replay'
    assert echo.received[-1]['body'] == '\n body \n'

    assert len(client.get('/api/v1/flows').json()) == 2
    assert tool(client, 'flow_clear') == {'deleted': 2, 'kept': 0}
    assert client.delete('/api/v1/flows').json() == {'deleted': 0, 'kept': 0}

    tool(client, 'proxy_stop')


def test_intercept_forward_with_edit_and_drop(
    client:   TestClient,
    workspace:    dict,
    echo:     EchoServer,
    settings: Settings,
    pool:     ThreadPoolExecutor,
) -> None:
    """
    A request held by the proxy is seen, edited and forwarded through MCP;
    the next one is dropped.
    """

    tool(client, 'proxy_start')
    tool(client, 'intercept_update', enabled=True)

    pending = browse(pool, settings, 'POST', f'{echo.url}/submit', content=b'original')
    item = wait_until(lambda: (tool(client, 'intercept_list') or [None])[0])

    assert item['direction'] == 'request'
    assert client.get('/api/v1/proxy/intercept').json()['held'][0]['id'] == item['id']

    detail = tool(client, 'intercept_get_item', item_id=item['id'])

    assert detail['raw_body'] == {'encoding': 'utf-8', 'content': 'original', 'size': 8}

    released = tool(client, 'intercept_forward', item_id=item['id'], body='edited by agent', url=f'{echo.url}/edited')

    assert released['decision'] == 'forward'
    assert released['edited'] is True
    assert pending.result(timeout=30).status_code == 200
    assert echo.received[-1]['path'] == '/edited'
    assert echo.received[-1]['body'] == 'edited by agent'
    assert tool_error(client, 'intercept_forward', item_id=item['id'])['code'] == 'conflict'
    assert tool_error(client, 'intercept_forward', item_id=item['id'] + 1, status_code=200)['code'] == 'not_found'

    dropped = browse(pool, settings, 'GET', f'{echo.url}/drop-me')
    item = wait_until(lambda: (tool(client, 'intercept_list') or [None])[0])

    assert tool(client, 'intercept_drop', item_id=item['id'])['decision'] == 'drop'
    assert dropped.result(timeout=30).status_code == 502

    kept = browse(pool, settings, 'GET', f'{echo.url}/released')
    wait_until(lambda: tool(client, 'intercept_list'))

    assert tool(client, 'intercept_release_all') == {'released': 1}
    assert kept.result(timeout=30).status_code == 200

    tool(client, 'intercept_update', enabled=False)
    tool(client, 'proxy_stop')


def test_intercept_rule_tools_share_rules_with_the_api(client: TestClient) -> None:
    """
    Rules set through MCP are the rules the REST API reports, validation
    errors carry the same index and field, and the tester uses them.
    """

    assert tool(client, 'intercept_rules_get') == []

    exclude_assets = {
        'action':   'exclude',
        'target':   'request',
        'field':    'path',
        'operator': 'regex',
        'value':    r'\.(png|css|js)$',
    }

    state = tool(client, 'intercept_rules_set', rules=[exclude_assets])

    assert state['rules'] == client.get('/api/v1/proxy/intercept').json()['rules']
    assert tool(client, 'intercept_rules_get') == state['rules']

    error = tool_error(client, 'intercept_rules_set', rules=[exclude_assets, {**exclude_assets, 'field': 'status'}])

    assert error['code'] == 'invalid_value'
    assert error['details'] == {'index': 1, 'field': 'target'}
    structural = tool_error(client, 'intercept_rules_set', rules=[{**exclude_assets, 'operator': 'like'}])

    assert structural['code'] == 'invalid_value'
    assert structural['details'][0]['field'] == 'rules.0.operator'
    assert tool(client, 'intercept_rules_get') == state['rules']

    sample = {'method': 'GET', 'url': 'http://127.0.0.1/static/app.js'}
    tested = tool(client, 'intercept_rules_test', sample=sample)

    assert tested['held'] is False
    assert tested['verdict'] == 'excluded'
    assert tested['results'][0]['id'] == state['rules'][0]['id']

    single = tool(client, 'intercept_rules_test', sample=sample, rule={**exclude_assets, 'value': r'\.html$'})

    assert single['verdict'] == 'no_include_rules'
    assert tool_error(client, 'intercept_rules_test', sample=sample, rule=exclude_assets, rules=[])['code'] == 'invalid_value'

    assert tool(client, 'intercept_rules_set', rules=[])['rules'] == []


def test_signature_tools_follow_api_rules(client: TestClient) -> None:
    """
    Signatures are validated by the engine; built-ins stay read-only.
    """

    builtin = tool(client, 'signature_list', source='builtin')

    assert len(builtin) >= 20
    assert 'template' in tool(client, 'signature_get', signature_pk=builtin[0]['id'])

    assert tool(client, 'signature_validate', template=VALID_TEMPLATE)['valid'] is True
    assert tool(client, 'signature_validate', template='id: x\nseverity: extreme\n')['valid'] is False
    assert tool_error(client, 'signature_create', template='id: x\nseverity: extreme\n')['code'] == 'signature_invalid'

    created = tool(client, 'signature_create', template=VALID_TEMPLATE)

    assert created['source'] == 'user'
    assert tool_error(client, 'signature_create', template=VALID_TEMPLATE)['code'] == 'conflict'

    renamed = tool(client, 'signature_update', signature_pk=created['id'], template=VALID_TEMPLATE.replace('Lab reflection', 'Renamed'))

    assert renamed['name'] == 'Renamed'
    assert tool(client, 'signature_set_active', signature_pk=created['id'], active=False)['is_active'] is False
    assert tool(client, 'signature_list', search='lab-reflection', active=False)[0]['id'] == created['id']
    assert tool(client, 'signature_delete', signature_pk=created['id']) == {'deleted': created['id']}

    assert tool_error(client, 'signature_update', signature_pk=builtin[0]['id'], template=VALID_TEMPLATE)['code'] == 'conflict'
    assert tool_error(client, 'signature_delete', signature_pk=builtin[0]['id'])['code'] == 'conflict'
    assert tool(client, 'signature_set_active', signature_pk=builtin[0]['id'], active=False)['is_active'] is False


def test_scan_started_through_mcp_runs_and_reports(client: TestClient, workspace: dict, lab_server: str) -> None:
    """
    A scan started through MCP runs in the shared scan runner, exposes its
    progress and log, and records findings.
    """

    assert {engine['name'] for engine in tool(client, 'engine_list')} >= {'crawler', 'signature'}

    target = tool(client, 'target_create', identifier='127.0.0.1')

    scan = tool(
        client, 'scan_start',
        target_id = target['id'],
        url       = f'{lab_server}/',
        config    = {'signatures': {'tags': ['xss']}},
    )

    assert scan['status'] == 'queued'

    final = wait_until(
        lambda: (lambda current: current if current['status'] in {'completed', 'failed', 'cancelled'} else None)(
            tool(client, 'scan_get', scan_id=scan['id'])
        ),
        timeout = 120,
    )

    assert final['status'] == 'completed'
    assert final['log_lines'] > 0
    assert 'log' not in final

    logs = tool(client, 'scan_logs', scan_id=scan['id'], tail=1)

    assert logs['total'] == final['log_lines']
    assert logs['lines'][0]['text'].startswith('Scan completed')
    assert any('/search' in (item['affected_url'] or '') for item in tool(client, 'finding_list'))
    assert tool(client, 'scan_list', status='completed')[0]['id'] == scan['id']
    assert tool_error(client, 'scan_cancel', scan_id=scan['id'])['code'] == 'invalid_state'
    assert tool(client, 'scan_delete', scan_id=scan['id']) == {'deleted': scan['id']}
    assert tool(client, 'scan_list') == []


def test_a_call_that_fails_unexpectedly_is_still_audited(client: TestClient, workspace: dict, monkeypatch: pytest.MonkeyPatch) -> None:
    """
    The audit trail holds every call, also the ones that hit a number the
    database cannot hold or a fault in Phantom itself.
    """

    assert tool_error(client, 'finding_get', finding_id=10 ** 30)['code'] == 'invalid_value'

    async def broken(*_args, **_kwargs):
        raise RuntimeError('a fault')

    monkeypatch.setattr(FindingService, 'get', broken)
    answer = rpc(client, 'tools/call', {'name': 'finding_get', 'arguments': {'finding_id': 1}})

    assert answer.json()['result']['isError'] and 'a fault' not in answer.text

    async def codes() -> list:
        async with client.app.state.container.session_factory() as session:
            return list((await session.execute(select(AgentAudit.error_code).where(AgentAudit.operation == 'finding_get').order_by(AgentAudit.id))).scalars())

    assert client.portal.call(codes) == ['invalid_value', 'internal_error']
