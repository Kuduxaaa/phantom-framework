"""
The HackerOne adapter against recorded API shapes: basic auth, pages
followed through `links.next` (never off the API), engagement states kept
distinct, scope items with submission and bounty eligibility apart,
rate limits retried, and refusals mapped to stable codes. Scope items map
to workspace entries without treating missing information as permission,
and snapshot diffs say when scope widened.
"""

import asyncio
import base64

import httpx
import pytest

from app.core.bounty.diff import scope_diff
from app.core.bounty.hackerone import HackerOneProvider, relative
from app.core.bounty.scope_map import entries_of
from app.core.bounty.types import ProviderError, ProviderScope
from tests.bounty_fixtures import HackerOneFixture, no_wait, program, scope


def fixture() -> HackerOneFixture:
    return HackerOneFixture(
        programs = [program('acme', 'Acme', identifier='1'), program('quiet', 'Quiet', state='soft_launched', submission='paused', bounties=False, identifier='2'), program('gone', 'Gone', submission='disabled', identifier='3')],
        scopes   = {'acme': [
            scope('10', 'URL', 'api.acme.test', instruction='Use your own account'),
            scope('11', 'WILDCARD', '*.acme.test', bounty=None),
            scope('12', 'URL', 'https://shop.acme.test/checkout'),
            scope('13', 'URL', 'legacy.acme.test', submission=False, bounty=False),
            scope('14', 'GOOGLE_PLAY_APP_ID', 'com.acme.app'),
            scope('15', 'OTHER', 'Anything owned by Acme'),
            scope('16', 'CIDR', '10.20.0.0/16'),
        ]},
        page_size = 2,
    )


def run(coroutine):
    return asyncio.run(coroutine)


def test_programs_pages_and_states() -> None:
    server = fixture()

    async def go():
        provider = HackerOneProvider('alice', 'secret-token', transport=server.transport(), sleep=no_wait)

        try:
            return await provider.all_programs(), await provider.program('quiet'), await provider.scopes('acme')
        finally:
            await provider.close()

    programs, quiet, scopes = run(go())

    assert [item.handle for item in programs] == ['acme', 'quiet', 'gone']
    assert [(item.visibility, item.submissions, item.offers_bounties) for item in programs] == [('public', 'open', True), ('private', 'paused', False), ('public', 'closed', True)]
    assert quiet.policy.startswith('# Quiet policy') and quiet.url == 'https://hackerone.com/quiet'
    assert len(scopes) == 7 and scopes[1].bounty is None and scopes[3].in_scope is False
    assert server.auth == 'Basic ' + base64.b64encode(b'alice:secret-token').decode()
    assert len([call for call in server.calls if call.startswith('/v1/hackers/programs?')]) == 2


def test_refusals_and_rate_limits() -> None:
    server = fixture()
    server.limited = 2

    async def call(provider_call):
        provider = HackerOneProvider('alice', 'token', transport=server.transport(), sleep=no_wait)

        try:
            return await provider_call(provider)
        finally:
            await provider.close()

    assert run(call(lambda provider: provider.identity())).username == 'alice'

    for status, code in ((401, 'auth_failed'), (403, 'forbidden'), (500, 'unavailable')):
        server.refuse = status

        with pytest.raises(ProviderError) as raised:
            run(call(lambda provider: provider.identity()))

        assert raised.value.code == code

    server.refuse = None

    with pytest.raises(ProviderError) as raised:
        run(call(lambda provider: provider.program('nobody')))

    assert raised.value.code == 'not_found'
    assert relative('https://evil.test/v1/hackers/programs') is None and relative('//evil.test/x') is None


def test_scope_items_map_to_entries_without_assuming_permission() -> None:
    items = [ProviderScope(**{key: value for key, value in {
        'provider_id': raw['id'], 'asset_type': raw['attributes']['asset_type'], 'identifier': raw['attributes']['asset_identifier'],
        'in_scope': raw['attributes']['eligible_for_submission'], 'bounty': raw['attributes'].get('eligible_for_bounty'),
        'instruction': raw['attributes']['instruction'] or None,
    }.items()}) for raw in fixture().scopes['acme']]

    entries = entries_of(items, 'hackerone')
    shaped = [(entry['value'], entry.get('kind'), entry['effect'], entry['eligibility']) for entry in entries]

    assert shaped == [
        ('api.acme.test', None, 'include', 'eligible'),
        ('*.acme.test', None, 'include', 'unknown'),
        ('https://shop.acme.test/checkout', None, 'include', 'eligible'),
        ('legacy.acme.test', None, 'exclude', 'ineligible'),
        ('com.acme.app', 'app', 'include', 'eligible'),
        ('Anything owned by Acme', 'other', 'include', 'eligible'),
        ('10.20.0.0/16', None, 'include', 'eligible'),
    ]
    assert all(entry['source'] == 'import:hackerone' for entry in entries)
    assert 'Use your own account' in entries[0]['note']


def test_diffs_say_when_scope_widened() -> None:
    before = [{'provider_id': '1', 'identifier': 'a.test', 'in_scope': True, 'bounty': True}, {'provider_id': '2', 'identifier': 'b.test', 'in_scope': False, 'bounty': False}]
    narrowed = scope_diff(before, [before[0]])

    assert (len(narrowed['removed']), narrowed['widened']) == (1, False)

    opened = scope_diff(before, [before[0], {**before[1], 'in_scope': True}])

    assert opened['changed'][0]['fields'] == {'in_scope': [False, True]} and opened['widened'] is True
    assert scope_diff(before, [*before, {'provider_id': '3', 'identifier': 'c.test', 'in_scope': True}])['widened'] is True


@pytest.mark.parametrize('read', [lambda provider: provider.identity(), lambda provider: provider.program('acme'), lambda provider: provider.programs()])
def test_an_answer_that_is_not_an_object_is_a_changed_api(read) -> None:
    """
    Such an answer to the credentials check does not pass for accepted
    credentials.
    """

    async def go():
        provider = HackerOneProvider('alice', 'secret-token', transport=httpx.MockTransport(lambda request: httpx.Response(200, json=[])), sleep=no_wait)

        try:
            await read(provider)
        finally:
            await provider.close()

    with pytest.raises(ProviderError) as raised:
        run(go())

    assert raised.value.code == 'api_changed'
