"""
Private engagements: scope files in three forms; an engagement recorded
by hand with its authorization lives under a local account, never
reaches a platform, makes a workspace whose engagement window is the
authorization's dates, keeps policy versions, and applies a narrowing
scope edit at once while a widening one waits for Adopt.
"""

import pytest

from fastapi.testclient import TestClient

from app.core.bounty.scope_file import parse_scope
from app.core.exceptions import InvalidValueError


BASE = '/api/v1/bounty'

SCOPE = """# Acme client engagement
*.acme.test
https://app.acme.test/admin #client console
- legacy.acme.test
out: 10.0.0.0/8
"""


def test_scope_files_in_lines_csv_and_json() -> None:
    lines = parse_scope(SCOPE)

    assert [(item.identifier, item.asset_type, item.in_scope) for item in lines] == [
        ('*.acme.test', 'WILDCARD', True), ('https://app.acme.test/admin', 'URL', True), ('legacy.acme.test', 'DOMAIN', False), ('10.0.0.0/8', 'CIDR', False),
    ]

    table = parse_scope('identifier,in_scope,instruction\napi.acme.test,yes,Use test tenant\nstatus.acme.test,no,\n')

    assert [(item.identifier, item.in_scope, item.instruction) for item in table] == [('api.acme.test', True, 'Use test tenant'), ('status.acme.test', False, None)]

    document = parse_scope('[{"identifier": "203.0.113.7", "bounty": false}, "shop.acme.test", {"asset": "com.acme.app", "asset_type": "google_play_app_id"}]')

    assert [(item.identifier, item.asset_type, item.bounty) for item in document] == [('203.0.113.7', 'IP_ADDRESS', False), ('shop.acme.test', 'DOMAIN', None), ('com.acme.app', 'GOOGLE_PLAY_APP_ID', None)]

    with pytest.raises(InvalidValueError):
        parse_scope('# only a comment\n')

    with pytest.raises(InvalidValueError):
        parse_scope('[{"in_scope": true}]')


def test_a_private_engagement_becomes_a_workspace_with_its_window(client: TestClient) -> None:
    created = client.post(f'{BASE}/engagements', json={
        'name': 'Acme client test', 'url': 'https://tickets.acme.test/SEC-42', 'policy': '# Rules\n\nNo denial of service.', 'scope': SCOPE,
        'authorization': {'granted_by': 'Jane Roe, CISO', 'reference': 'SOW 2026-11', 'starts_on': '2026-12-01', 'ends_on': '2026-12-31'},
    })

    assert created.status_code == 201, created.text
    program = created.json()

    assert program['provider'] == 'manual' and program['raw']['authorization']['granted_by'] == 'Jane Roe, CISO'
    assert program['scope_items'] == 4 and program['asset_types'] == ['CIDR', 'DOMAIN', 'URL', 'WILDCARD']

    accounts = client.get(f'{BASE}/accounts').json()

    assert [(item['provider'], item['label']) for item in accounts] == [('manual', 'Private engagements')]
    assert client.post(f'{BASE}/programs/{program["id"]}/refresh').status_code == 422
    assert client.post(f'{BASE}/accounts/{accounts[0]["id"]}/sync').json()['error']['details']['code'] == 'manual'

    assert client.put(f'{BASE}/programs/{program["id"]}/workspace', json={'confirm': True}).json()['in_use'] is True

    engagement = client.get('/api/v1/engagement').json()

    assert engagement['starts_on'] == '2026-12-01' and engagement['ends_on'] == '2026-12-31'

    entries = {row['value']: row['effect'] for row in client.get('/api/v1/scope/entries').json()}

    assert entries['*.acme.test'] == 'include' and entries['legacy.acme.test'] == 'exclude'

    narrowed = client.patch(f'{BASE}/engagements/{program["id"]}', json={'scope': SCOPE.replace('*.acme.test\n', ''), 'policy': '# Rules\n\nNo denial of service. No phishing.'}).json()
    entries = {row['value'] for row in client.get('/api/v1/scope/entries').json() if row['source'] == 'import:manual'}

    assert '*.acme.test' not in entries and 'https://app.acme.test/admin' in entries
    assert len(client.get(f'{BASE}/programs/{program["id"]}/policy-history').json()) == 2
    assert narrowed['policy'].endswith('No phishing.')

    client.patch(f'{BASE}/engagements/{program["id"]}', json={'scope': SCOPE.replace('*.acme.test\n', 'new.acme.test\n')})
    snapshots = client.get(f'{BASE}/programs/{program["id"]}/snapshots').json()
    entries = {row['value'] for row in client.get('/api/v1/scope/entries').json()}

    assert snapshots[0]['widened'] is True and 'new.acme.test' not in entries

    assert client.patch(f'{BASE}/engagements/{program["id"]}', json={'authorization': {'granted_by': 'x', 'starts_on': '2026-12-31', 'ends_on': '2026-12-01'}}).status_code == 422
