"""
The researcher's cockpit: a program's dashboard shows its scope version,
latest change and the engagement and research in its workspace; the overview
lists programs with workspace; analytics count report outcomes by the
platform's states and only the rewards the platform recorded.
"""

from fastapi.testclient import TestClient

from tests.bounty_fixtures import HackerOneFixture, program, report, scope


BASE = '/api/v1/bounty'


def test_dashboard_overview_and_analytics(client: TestClient) -> None:
    server = HackerOneFixture(
        programs=[program('acme', 'Acme', identifier='1', bounty_earned_for_user=1500.0), program('beta', 'Beta', identifier='2')],
        scopes={'acme': [scope('11', 'URL', 'https://api.acme.test')], 'beta': [scope('21', 'URL', 'https://beta.test')]},
        reports=[report('r1', 'IDOR', 'triaged'), report('r2', 'XSS', 'duplicate'), report('r3', 'SSRF', 'resolved', rating='critical'), report('r4', 'Info leak', 'not-applicable', rating=None)],
    )
    client.app.state.container.bounty_transport = server.transport()
    account = client.post(f'{BASE}/accounts', json={'label': 'Main', 'username': 'alice', 'token': 'tok-123'}).json()

    client.post(f'{BASE}/accounts/{account["id"]}/sync')
    ids = {item['handle']: item['id'] for item in client.get(f'{BASE}/directory').json()['items']}

    for program_id in ids.values():
        client.post(f'{BASE}/programs/{program_id}/refresh')

    client.put(f'{BASE}/programs/{ids["acme"]}/workspace', json={'confirm': True})
    target = client.post('/api/v1/targets', json={'identifier': 'api.acme.test'}).json()
    client.post('/api/v1/findings', json={'target_id': target['id'], 'title': 'IDOR'})
    client.patch(f'{BASE}/programs/{ids["acme"]}', json={'notes': 'Use the staging tenant.'})

    server.scopes['acme'].append(scope('12', 'URL', 'https://admin.acme.test'))
    client.post(f'{BASE}/programs/{ids["acme"]}/refresh')

    board = client.get(f'{BASE}/programs/{ids["acme"]}/dashboard').json()

    assert board['scope_version'] == 2 and board['last_change'] == {'added': 1, 'removed': 0, 'changed': 0} and board['pending_review'] is True
    assert board['active_testing'] is True and board['targets'] >= 1
    assert board['findings'] == {'new': 1} and board['notes'] == 'Use the staging tenant.'

    beta = client.get(f'{BASE}/programs/{ids["beta"]}/dashboard').json()

    assert beta['in_use'] is False and beta['scope_version'] == 1

    overview = client.get(f'{BASE}/overview').json()

    assert [row['program_name'] for row in overview] == ['Acme'] and overview[0]['findings'] == {'new': 1} and overview[0]['notes'] == 'Use the staging tenant.'

    client.post(f'{BASE}/accounts/{account["id"]}/reports/sync')
    numbers = client.get(f'{BASE}/analytics').json()

    assert numbers['reports'] == 4 and numbers['accepted'] == 2 and numbers['duplicates'] == 1
    assert numbers['by_state'] == {'triaged': 1, 'duplicate': 1, 'resolved': 1, 'not_applicable': 1}
    assert numbers['earned'] == [{'program': 'Acme', 'provider': 'hackerone', 'currency': 'usd', 'amount': 1500.0}]
    assert numbers['earned_totals'] == {'hackerone:usd': 1500.0}
