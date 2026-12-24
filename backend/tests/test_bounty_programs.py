"""
Bounty accounts and the program directory against the recorded HackerOne
shapes: a refused token is not kept, a kept token is never returned and
is stored encrypted, sync is read-only and keeps programs that disappear
as unlisted, scope refreshes make snapshots only on change, a vault is
created from a program only with confirmation and gets the scope with
eligibility and exclusions, narrowing applies at once while widening
waits for adoption, and agents can do none of it.
"""

from fastapi.testclient import TestClient

from app.models import BountyAccount
from tests.agent_support import issue_token
from tests.bounty_fixtures import HackerOneFixture, program, scope


BASE = '/api/v1/bounty'


def setup(client: TestClient) -> HackerOneFixture:
    server = HackerOneFixture(
        programs = [program('acme', 'Acme', identifier='1'), program('quiet', 'Quiet', state='soft_launched', submission='paused', bounties=False, identifier='2')],
        scopes   = {'acme': [scope('10', 'URL', 'api.acme.test'), scope('11', 'WILDCARD', '*.acme.test', bounty=None), scope('13', 'URL', 'legacy.acme.test', submission=False, bounty=False)]},
    )
    client.app.state.container.bounty_transport = server.transport()

    return server


def connect(client: TestClient) -> dict:
    response = client.post(f'{BASE}/accounts', json={'label': 'Main', 'username': 'alice', 'token': 'tok-123'})

    assert response.status_code == 201, response.text

    return response.json()


def test_accounts_keep_tokens_secret(client: TestClient) -> None:
    server = setup(client)
    server.refuse = 401

    refused = client.post(f'{BASE}/accounts', json={'label': 'Main', 'username': 'alice', 'token': 'wrong'})

    assert refused.status_code == 422 and refused.json()['error']['details']['code'] == 'auth_failed'
    assert client.get(f'{BASE}/accounts').json() == []

    server.refuse = None
    account = connect(client)

    assert account['status'] == 'connected' and 'token' not in account and 'secret' not in account
    assert account['capabilities'] == ['account', 'programs', 'program_details', 'scopes', 'reports', 'weaknesses', 'hacktivity', 'earnings', 'report_activity']

    async def stored() -> str:
        async with client.app.state.container.session_factory() as session:
            return (await session.get(BountyAccount, account['id'])).secret

    assert 'tok-123' not in client.portal.call(stored)

    server.refuse = 403

    assert client.post(f'{BASE}/accounts/{account["id"]}/check').json()['status'] == 'forbidden'


def test_sync_refresh_vault_and_review(client: TestClient) -> None:
    server = setup(client)
    account = connect(client)

    synced = client.post(f'{BASE}/accounts/{account["id"]}/sync').json()

    assert (synced['added'], synced['account']['program_count']) == (2, 2)

    programs = {row['handle']: row for row in client.get(f'{BASE}/programs').json()}

    assert (programs['quiet']['visibility'], programs['quiet']['submissions'], programs['quiet']['offers_bounties']) == ('private', 'paused', False)
    assert [row['handle'] for row in client.get(f'{BASE}/programs', params={'submissions': 'open'}).json()] == ['acme']

    acme = programs['acme']['id']
    first = client.post(f'{BASE}/programs/{acme}/refresh').json()

    assert len(first['items']) == 3 and first['diff'] is None
    assert client.post(f'{BASE}/programs/{acme}/refresh').json()['id'] == first['id']
    assert client.post(f'{BASE}/programs/{acme}/vault', json={}).status_code == 409

    linked = client.post(f'{BASE}/programs/{acme}/vault', json={'confirm': True}).json()
    vault_id = linked['vault_id']
    entries = {row['value']: row for row in client.get(f'/api/v1/vaults/{vault_id}/scope/entries').json()}

    assert client.get(f'/api/v1/vaults/{vault_id}').json()['target_domain'] == 'api.acme.test'
    assert (entries['api.acme.test']['effect'], entries['api.acme.test']['eligibility']) == ('include', 'eligible')
    assert entries['*.acme.test']['eligibility'] == 'unknown'
    assert entries['legacy.acme.test']['effect'] == 'exclude'
    assert client.post(f'{BASE}/programs/{acme}/vault', json={'confirm': True}).status_code == 409

    server.scopes['acme'] = server.scopes['acme'][:2]
    narrowed = client.post(f'{BASE}/programs/{acme}/refresh').json()

    assert (narrowed['widened'], len(narrowed['diff']['removed'])) == (False, 1) and narrowed['adopted_at'] is not None
    assert 'legacy.acme.test' not in {row['value'] for row in client.get(f'/api/v1/vaults/{vault_id}/scope/entries').json()}

    server.scopes['acme'] = [*server.scopes['acme'], scope('20', 'URL', 'new.acme.test')]
    widened = client.post(f'{BASE}/programs/{acme}/refresh').json()

    assert (widened['widened'], widened['adopted_at']) == (True, None)
    assert client.get(f'{BASE}/programs/{acme}').json()['pending_review'] is True
    assert 'new.acme.test' not in {row['value'] for row in client.get(f'/api/v1/vaults/{vault_id}/scope/entries').json()}
    assert client.post(f'{BASE}/programs/{acme}/snapshots/{first["id"]}/adopt').status_code == 409

    adopted = client.post(f'{BASE}/programs/{acme}/snapshots/{widened["id"]}/adopt').json()

    assert adopted['adopted_at'] is not None
    assert 'new.acme.test' in {row['value'] for row in client.get(f'/api/v1/vaults/{vault_id}/scope/entries').json()}

    server.programs = server.programs[:1]

    assert client.post(f'{BASE}/accounts/{account["id"]}/sync').json()['unlisted'] == 1
    assert {row['handle']: row['listed'] for row in client.get(f'{BASE}/programs').json()} == {'acme': True, 'quiet': False}


def test_agents_are_refused(client: TestClient) -> None:
    setup(client)
    token, _ = issue_token(client, preset='full_access')

    response = client.get(f'{BASE}/accounts', headers={'Authorization': f'Bearer {token}'})

    assert response.status_code in (401, 403)


def test_a_vault_follows_a_programs_scope(client: TestClient) -> None:
    server = setup(client)
    server.scopes['quiet'] = [scope('20', 'URL', 'quiet.test')]
    account = connect(client)
    client.post(f'{BASE}/accounts/{account["id"]}/sync')
    programs = {row['handle']: row['id'] for row in client.get(f'{BASE}/programs').json()}
    vault = client.post('/api/v1/vaults', json={'name': 'Research', 'target_domain': 'mine.test'}).json()
    path = f'{BASE}/programs/{programs["acme"]}/workspace'
    ours = {'vault_id': vault['id'], 'confirm': True}

    def values() -> set:
        return {row['value'] for row in client.get(f'/api/v1/vaults/{vault["id"]}/scope/entries').json()}

    before = values()

    assert vault['scope_enabled'] is False
    assert client.put(path, json=ours).status_code == 409

    for program_id in programs.values():
        client.post(f'{BASE}/programs/{program_id}/refresh')

    assert client.put(path, json={'vault_id': vault['id']}).status_code == 409
    assert client.put(path, json={'vault_id': 9999, 'confirm': True}).status_code == 404

    used = client.put(path, json=ours)

    assert used.status_code == 200 and used.json()['vault_id'] == vault['id']
    assert client.get(f'/api/v1/vaults/{vault["id"]}').json()['scope_enabled'] is True
    assert {'api.acme.test', '*.acme.test'} <= values() and before <= values()

    client.put(f'{BASE}/programs/{programs["quiet"]}/workspace', json=ours)

    assert values() == before | {'quiet.test'}
    assert client.get(f'{BASE}/programs/{programs["acme"]}').json()['vault_id'] is None

    left = client.delete(f'{BASE}/programs/{programs["quiet"]}/workspace').json()

    assert left['vault_id'] is None and values() == before
    assert client.get(f'/api/v1/vaults/{vault["id"]}').json()['scope_enabled'] is True

    token, _row = issue_token(client)

    assert client.put(path, json=ours, headers={'Authorization': f'Bearer {token}'}).status_code in (401, 403)
