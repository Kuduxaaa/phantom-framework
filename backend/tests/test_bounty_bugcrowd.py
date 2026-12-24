"""
The Bugcrowd adapter against a stand-in built from its documented API:
the token header; engagements paged by offset with their states kept
apart; scope where a group's state applies to its targets and an
unstated one is never read as permission; submissions with Bugcrowd's
own states; each access problem kept distinct; rate limits retried; a
later page that fails ends a sync partial; the scope comes from an
engagement; and nothing but reads ever sent.
"""

import asyncio

import pytest

from fastapi.testclient import TestClient

from app.core.bounty.bugcrowd import BugcrowdProvider
from app.core.bounty.types import ProviderError
from tests.bugcrowd_fixtures import BugcrowdFixture, engagement, group, submission, target


BASE = '/api/v1/bounty'


def fixture() -> BugcrowdFixture:
    return BugcrowdFixture(
        engagements=[
            engagement('e1', 'Acme Corp', 'acme', state='live', visibility='public'),
            engagement('e2', 'Beta Inc', 'beta', state='paused', visibility='invite_only', rewards=False),
            engagement('e3', 'Gamma', 'gamma', state='ended', visibility='private', rewards=None),
        ],
        scopes={'e1': [
            group('g1', True, [target('t1', 'https://api.acme.test', 'api'), target('t2', '*.acme.test', 'website')]),
            group('g2', False, [target('t3', 'https://status.acme.test', 'website')]),
            group('g3', None, [target('t4', 'https://legacy.acme.test', 'website'), target('t5', 'https://app.acme.test', 'website', in_scope=True)]),
        ]},
        submissions=[submission('s1', 'e1', 'IDOR on invoices', state='triaged', severity='p2_high'), submission('s2', 'e2', 'Open redirect', state='not_applicable')],
        page=2,
    )


def run(coro):
    return asyncio.run(coro)


def test_the_adapter_reads_engagements_scope_and_submissions() -> None:
    server = fixture()

    async def go():
        provider = BugcrowdProvider('tok-id', 'tok-secret', transport=server.transport(), sleep=lambda _: asyncio.sleep(0))

        try:
            programs = await provider.all_programs()
            scope = await provider.scopes('e1')
            reports = await provider.reports()
            server.limited = 1
            again = await provider.program('e1')
        finally:
            await provider.close()

        return programs, scope, reports, again

    programs, scope, reports, again = run(go())

    assert server.auth == 'Token tok-id:tok-secret'
    assert [(item.handle, item.name, item.visibility, item.submissions, item.offers_bounties) for item in programs] == [
        ('e1', 'Acme Corp', 'public', 'open', True), ('e2', 'Beta Inc', 'invited', 'paused', False), ('e3', 'Gamma', 'private', 'closed', None),
    ]
    assert programs[0].url == 'https://bugcrowd.com/engagements/acme' and programs[0].policy.startswith('# Acme Corp')
    assert [(item.identifier, item.asset_type, item.in_scope) for item in scope] == [
        ('https://api.acme.test', 'API', True), ('*.acme.test', 'WEBSITE', True), ('https://status.acme.test', 'WEBSITE', False),
        ('https://legacy.acme.test', 'WEBSITE', False), ('https://app.acme.test', 'WEBSITE', True),
    ]
    assert 'did not say' in scope[3].instruction
    assert [(item.provider_id, item.state, item.program_handle, item.severity) for item in reports] == [('s1', 'triaged', 'e1', 'p2_high'), ('s2', 'not_applicable', 'e2', 'p3_moderate')]
    assert again.name == 'Acme Corp'
    assert set(server.methods) == {'GET'}


@pytest.mark.parametrize('status, code, stable', [
    (401, 'invalid_token', 'auth_failed'), (401, 'token_expired', 'token_expired'), (401, 'token_revoked', 'token_revoked'),
    (403, 'hacker_api_disabled', 'api_disabled'), (403, 'identity_not_verified', 'unverified'), (403, 'insufficient_scope', 'no_scope'),
    (403, 'user_banned', 'forbidden'),
])
def test_each_access_problem_stays_distinct(status: int, code: str, stable: str) -> None:
    server = fixture()
    server.error = (status, code)

    async def go():
        provider = BugcrowdProvider('id', 'secret', transport=server.transport())

        try:
            await provider.identity()
        finally:
            await provider.close()

    with pytest.raises(ProviderError) as raised:
        run(go())

    assert raised.value.code == stable


def test_accounts_sync_partial_pages_and_fill_the_scope(client: TestClient) -> None:
    server = fixture()
    client.app.state.container.bounty_transport = server.transport()

    refused = BugcrowdFixture([], {})
    refused.error = (403, 'identity_not_verified')
    client.app.state.container.bounty_transport = refused.transport()

    failed = client.post(f'{BASE}/accounts', json={'provider': 'bugcrowd', 'label': 'BC', 'username': 'id', 'token': 'secret'})

    assert failed.status_code == 422 and failed.json()['error']['details']['code'] == 'unverified'

    client.app.state.container.bounty_transport = server.transport()
    account = client.post(f'{BASE}/accounts', json={'provider': 'bugcrowd', 'label': 'BC', 'username': 'id', 'token': 'secret'}).json()

    assert account['provider'] == 'bugcrowd'

    synced = client.post(f'{BASE}/accounts/{account["id"]}/sync').json()

    assert synced['added'] == 3

    server.fail_offset = 2
    partial = client.post(f'{BASE}/accounts/{account["id"]}/sync').json()

    assert partial['unlisted'] == 0
    assert client.get(f'{BASE}/accounts/{account["id"]}/runs').json()[0]['outcome'] == 'partial'

    server.fail_offset = None
    acme = next(item['id'] for item in client.get(f'{BASE}/directory').json()['items'] if item['handle'] == 'e1')
    snapshot = client.post(f'{BASE}/programs/{acme}/refresh').json()

    assert len(snapshot['items']) == 5

    client.put(f'{BASE}/programs/{acme}/workspace', json={'confirm': True})
    entries = {row['value']: row for row in client.get('/api/v1/scope/entries').json()}

    assert entries['https://api.acme.test/']['effect'] == 'include' and entries['*.acme.test']['effect'] == 'include'
    assert entries['https://status.acme.test/']['effect'] == 'exclude' and entries['https://legacy.acme.test/']['effect'] == 'exclude'

    server.scopes['e1'][2] = group('g3', None, [target('t5', 'https://app.acme.test', 'website', in_scope=True), target('t6', 'https://new.acme.test', 'api', in_scope=True)])
    changed = client.post(f'{BASE}/programs/{acme}/refresh').json()

    assert changed['widened'] is True and [item['identifier'] for item in changed['diff']['added']] == ['https://new.acme.test']
    assert [item['identifier'] for item in changed['diff']['removed']] == ['https://legacy.acme.test']

    reports = client.post(f'{BASE}/accounts/{account["id"]}/reports/sync').json()

    assert reports['total'] == 2
    assert set(server.methods) == {'GET'}
