"""
Agent permissions: grant validation and presets, the requirement every
capability declares, enforcement per resource and action, workspace
isolation, the global payload library, secret reveal, the actions that
became grants (scope, history deletion, report review and export), the
hard rules and the audit trail.
"""

import json

import pytest

from fastapi.testclient import TestClient

from app.core.agents.permissions import APPLICABLE, Action, GrantSet, Resource
from app.core.agents.presets import PRESETS, READ_ONLY, matching_preset, preset
from app.core.exceptions import InvalidValueError
from tests.agent_support import issue_token
from tests.test_mcp import rpc, tool, tool_error


JWT = 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhbGljZSJ9.c2lnbmF0dXJlLXZhbHVlLWhlcmU'


def call(client: TestClient, token: str, name: str, /, **arguments) -> dict:
    """
    Call a tool with a token; the decoded result or error.
    """

    result = rpc(client, 'tools/call', {'name': name, 'arguments': arguments}, token=token).json()['result']

    return json.loads(result['content'][0]['text'])


def denied(result: dict) -> dict:
    """
    The details of a permission_denied error.
    """

    assert result['error']['code'] == 'permission_denied', result

    return result['error']['details']


def test_grant_sets_validate_and_presets_are_defined() -> None:
    """
    Only applicable actions can be granted; Read only is the default and
    grants nothing that changes data, tests or reveals.
    """

    with pytest.raises(InvalidValueError):
        GrantSet.parse({'sensitive': ['update']})

    with pytest.raises(InvalidValueError):
        GrantSet.parse({'engagement': ['execute']})

    assert GrantSet.parse({'notes': ['create', 'read'], 'files': []}).to_json() == {'notes': ['read', 'create']}
    assert all(actions == {Action.READ} for resource, actions in READ_ONLY if resource != Resource.BRIDGE)
    assert not READ_ONLY.allows(Resource.SENSITIVE, Action.READ) and not READ_ONLY.allows(Resource.TESTING, Action.EXECUTE)
    assert preset('full_access').grants == GrantSet.everything()
    assert preset('full_research').key == 'full_access'
    assert [item.key for item in PRESETS] == ['read_only', 'research_assistant', 'testing_partner', 'report_drafting', 'full_access']
    assert matching_preset(GrantSet.everything()) == 'full_access'
    assert matching_preset(preset('report_drafting').grants) == 'report_drafting'
    assert preset('testing_partner').grants.allows(Resource.TESTING, Action.EXECUTE)
    assert not preset('testing_partner').grants.allows(Resource.SENSITIVE, Action.READ)
    assert not any(Action.DELETE in actions for _resource, actions in preset('testing_partner').grants)
    assert set(APPLICABLE) == set(Resource)


def test_every_capability_declares_a_requirement(client: TestClient) -> None:
    """
    Every tool and resource carries `phantom/requires` metadata matching
    the toolkit's registry, and the registry names nothing else.
    """

    tools = rpc(client, 'tools/list').json()['result']['tools']
    resources = rpc(client, 'resources/list').json()['result']['resources']
    templates = rpc(client, 'resources/templates/list').json()['result']['resourceTemplates']
    registry = client.app.state.mcp_requirements

    assert {entry['name'] for entry in tools} | {entry.get('uri') or entry['uriTemplate'] for entry in (*resources, *templates)} == set(registry)

    for entry in tools:
        assert entry['_meta']['phantom/requires'] == registry[entry['name']].label

    for entry in (*resources, *templates):
        assert entry['_meta']['phantom/requires'] == registry[entry.get('uri') or entry['uriTemplate']].label


def test_read_only_token_reads_but_cannot_change_or_test(client: TestClient, workspace: dict) -> None:
    """
    The default preset reads; creating, deleting and testing are refused
    with the resource and action in the details.
    """

    plaintext, _token = issue_token(client, preset='read_only')

    assert call(client, plaintext, 'finding_list') == []
    assert call(client, plaintext, 'note_list')['items'] == []

    assert denied(call(client, plaintext, 'note_create', title='x')) == {
        'resource': 'notes', 'action': 'create',
    }
    assert denied(call(client, plaintext, 'flow_replay', method='GET', url='http://127.0.0.1:9/'))['resource'] == 'testing'
    assert denied(call(client, plaintext, 'tag_delete', tag_id=1))['action'] == 'delete'


def test_research_assistant_writes_research_data_only(client: TestClient, workspace: dict) -> None:
    """
    Research assistant creates notes and tags but cannot delete, test or
    draft reports.
    """

    plaintext, _token = issue_token(client, preset='research_assistant')

    assert 'error' not in call(client, plaintext, 'note_create', title='Recon')
    assert 'error' not in call(client, plaintext, 'tag_create', name='idor')
    assert denied(call(client, plaintext, 'report_create', template='bug_bounty', finding_ids=[]))['resource'] == 'reports'
    assert denied(call(client, plaintext, 'scan_start', target_id=1))['action'] == 'execute'


def test_reveal_needs_policy_and_sensitive_grant(client: TestClient, workspace: dict) -> None:
    """
    With the user's policy allowing reveal, only a token holding
    sensitive.read gets unmasked values; in reveal mode a token without it
    still gets redacted results.
    """

    target = tool(client, 'target_create', identifier='127.0.0.1')
    finding = tool(client, 'finding_create', target_id=target['id'], title='Leak', severity='high', poc=f'Authorization: Bearer {JWT}')
    reader, _token = issue_token(client, preset='read_only')

    client.put('/api/v1/settings/redaction', json={'mcp': {'mode': 'redact', 'allow_reveal_argument': True}})

    assert denied(call(client, reader, 'finding_get', finding_id=finding['id'], reveal_secrets=True))['resource'] == 'sensitive'
    assert tool(client, 'finding_get', finding_id=finding['id'], reveal_secrets=True)['redacted'] is False

    client.put('/api/v1/settings/redaction', json={'mcp': {'mode': 'reveal', 'allow_reveal_argument': False}})

    masked = call(client, reader, 'finding_get', finding_id=finding['id'])

    assert masked['redacted'] is True and JWT not in json.dumps(masked)


def test_workspace_scope_history_and_reports_follow_grants(client: TestClient, workspace: dict) -> None:
    """
    Changing scope, deleting history and finalising or exporting reports
    are ordinary grants: refused without them, done with Full access;
    even then an agent narrows a scope but never widens it.
    """

    assistant, _token = issue_token(client, preset='research_assistant')
    report = tool(client, 'report_create', template='custom', title='Draft', finding_ids=[])

    for name, arguments, resource in (
        ('workspace_update', {'scope_in': ['*.wide.test']}, 'engagement'),
        ('target_create', {'identifier': 'mine.test'}, 'engagement'),
        ('target_delete', {'target_id': 1}, 'engagement'),
        ('flow_clear', {}, 'http_evidence'),
        ('flow_prune_apply', {'max_flows': 1}, 'http_evidence'),
        ('report_status', {'report_id': report['id'], 'status': 'final', 'force': True}, 'reports'),
        ('report_export', {'report_id': report['id'], 'format': 'markdown', 'force': True}, 'reports'),
    ):
        assert denied(call(client, assistant, name, **arguments))['resource'] == resource

    assert client.get('/api/v1/workspace').json()['scope_rules'] == workspace['scope_rules']

    narrowed = tool(client, 'workspace_update', scope_out=['127.0.0.2'])
    widening = tool_error(client, 'workspace_update', scope_in=['*.wide.test'])
    review = tool(client, 'report_status', report_id=report['id'], status='in_review')
    final = tool(client, 'report_status', report_id=report['id'], status='final', force=True)
    exported = tool(client, 'report_export', report_id=report['id'], format='markdown', force=True)

    assert narrowed['scope_rules']['out'] == ['127.0.0.2'] and widening['code'] == 'permission_denied'
    assert review['status'] == 'in_review' and final['status'] == 'final' and final['locked'] is True
    assert exported['filename'].endswith('.md') and exported['redacted_in_file'] is True
    assert tool(client, 'flow_clear') == {'deleted': 0, 'kept': 0}


def test_hard_rules_hold_with_every_grant(client: TestClient, workspace: dict) -> None:
    """
    Full access still has no capability that changes tokens, grants,
    providers, connections, the MCP switch or the privacy policies, and
    cannot reach the user-only connections and settings routes.
    """

    full, _token = issue_token(client, preset='full_access')
    names = {entry['name'] for entry in rpc(client, 'tools/list', token=full).json()['result']['tools']}
    forbidden = ('token', 'grant', 'provider', 'connection', 'redaction', 'mcp_', 'retention_set', 'intruder_policy')

    assert not [name for name in names if any(word in name for word in forbidden)]

    for method, path, body in (
        ('post', '/api/v1/connections/tokens', {'name': 'Escalate'}),
        ('put', '/api/v1/settings/redaction', {'mcp': {'mode': 'reveal', 'allow_reveal_argument': True}}),
        ('put', '/api/v1/settings/mcp', {'enabled': False}),
    ):
        response = client.request(method, path, json=body, headers={'Authorization': f'Bearer {full}'})

        assert response.status_code in (401, 403), (path, response.status_code)

    assert client.get('/api/v1/settings/redaction').json()['mcp']['mode'] == 'redact'


def test_audit_rows_name_the_operation_never_the_content(client: TestClient, workspace: dict) -> None:
    """
    Each call is audited with operation, grant, workspace, outcome and object
    ids; arguments and content are not recorded.
    """

    plaintext, token = issue_token(client, preset='research_assistant')
    note = call(client, plaintext, 'note_create', title='TOPSECRET-TITLE', content='TOPSECRET-BODY')
    note_id = note.get('id', note.get('note', {}).get('id'))

    call(client, plaintext, 'note_get', note_id=note_id)
    call(client, plaintext, 'finding_delete', finding_id=7)

    page = client.get('/api/v1/connections/activity', params={'token_id': token['id']}).json()
    rows = {row['operation']: row for row in page['items']}

    assert 'TOPSECRET' not in json.dumps(page) and plaintext not in json.dumps(page)
    assert (rows['note_create']['resource'], rows['note_create']['action'], rows['note_create']['outcome']) == ('notes', 'create', 'ok')
    assert rows['note_get']['object_refs'] == {'note_id': note_id}
    assert (rows['finding_delete']['outcome'], rows['finding_delete']['error_code']) == ('denied', 'permission_denied')
    assert client.get('/api/v1/connections/activity', params={'outcome': 'denied', 'token_id': token['id']}).json()['items'][0]['operation'] == 'finding_delete'

    first = client.get('/api/v1/connections/activity', params={'limit': 1}).json()

    assert len(first['items']) == 1 and first['next_before'] == first['items'][0]['id']
