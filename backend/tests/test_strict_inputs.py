"""
Values and credentials that must not slip through: CVSS scores, emptied
fields, agent tokens on the user's API, searches with wildcard characters
and query strings, cookies followed by attributes.
"""

import pytest

from fastapi.testclient import TestClient

from app.core.redaction.text import redact_text
from app.core.scope import ScopePolicy
from app.services.providers.turns.tools import DRAFTS, SELF_GATED


@pytest.fixture
def finding(client: TestClient, workspace: dict) -> dict:
    target = client.post('/api/v1/targets', json={'identifier': '127.0.0.1'}).json()

    return client.post('/api/v1/findings', json={'target_id': target['id'], 'title': 'A finding', 'affected_url': 'http://127.0.0.1/a'}).json()


@pytest.mark.parametrize('score, stored', [('9.8', '9.8'), ('10', '10.0'), (7.5, '7.5'), ('', None), (None, None)])
def test_cvss_scores_are_kept_as_numbers(client: TestClient, finding: dict, score: object, stored: object) -> None:
    changed = client.patch(f'/api/v1/findings/{finding["id"]}', json={'cvss_score': score})

    assert changed.status_code == 200, changed.text
    assert changed.json()['cvss_score'] == stored


@pytest.mark.parametrize('field, value', [('cvss_score', '99'), ('cvss_score', '-1'), ('cvss_score', 'abc'), ('cvss_score', '9.85'), ('title', None), ('status', None), ('severity', None)])
def test_impossible_values_are_refused_by_name(client: TestClient, finding: dict, field: str, value: object) -> None:
    refused = client.patch(f'/api/v1/findings/{finding["id"]}', json={field: value})

    assert refused.status_code == 422
    assert refused.json()['error']['details']['errors'][0]['field'] == field


@pytest.mark.parametrize('scheme', ['Bearer', 'bearer'])
def test_agent_tokens_do_not_act_as_the_user(client: TestClient, workspace: dict, scheme: str) -> None:
    refused = client.post('/api/v1/notes', json={'title': 'Mine'}, headers={'Authorization': f'{scheme} phm_pat_bogus'})

    assert refused.status_code == 403 and refused.json()['error']['code'] == 'agent_token'
    assert client.get('/api/v1/notes').status_code == 200


def test_wildcards_are_ordinary_characters_in_a_finding_search(client: TestClient, finding: dict) -> None:
    found = lambda text: len(client.get('/api/v1/findings', params={'search': text}).json())

    assert (found('finding'), found('_'), found('%')) == (1, 0, 0)


def test_a_cookie_keeps_the_semicolon_after_it() -> None:
    masked = redact_text('sid=0123456789abcdef0123456789abcdef; Path=/')

    assert masked.startswith('sid=••••••••') and masked.endswith('32 chars); Path=/')


def test_an_excluded_path_is_named_not_its_host() -> None:
    policy = ScopePolicy.from_rules({'in': ['shop.test'], 'out_urls': ['https://shop.test/admin']})

    assert policy.refused_name('https://shop.test/admin/x?a=1') == 'https://shop.test/admin/x'
    assert policy.refused_name('https://other.test/x') == 'other.test'


def test_only_tools_that_send_nothing_are_drafts(client: TestClient) -> None:
    needs = client.app.state.mcp_requirements

    assert DRAFTS <= set(needs) and not DRAFTS & SELF_GATED
    assert {needs[name].action.value for name in DRAFTS} <= {'create', 'update'}
    assert not {'repeater_send', 'attack_start', 'scan_start', 'flow_replay'} & DRAFTS


def test_history_search_reads_the_query_and_takes_wildcards_literally(client: TestClient, workspace: dict) -> None:
    from tests.annotations_support import seed_flows

    first, _ = seed_flows(client, [{'path': '/item', 'query': 'ref=a_b'}, {'path': '/item', 'query': 'ref=axb'}])
    found = lambda text: [flow['id'] for flow in client.get('/api/v1/flows', params={'search': text}).json()]

    assert found('ref=a_b') == [first] and found('/item?ref=a_') == [first]
    assert len(found('ref=')) == 2 and found('%') == []
