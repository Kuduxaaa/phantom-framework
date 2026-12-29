"""
Slack and Linear (`docs/design/integrations.md`): connecting, choosing
where they may be asked, and who may change that.
"""

import pytest

from fastapi.testclient import TestClient

from tests.agent_support import bearer, issue_token


ROOT = '/api/v1/integrations'


def test_nothing_is_connected_at_first(client: TestClient, workspace: dict) -> None:
    listed = client.get(ROOT).json()

    assert [(item['kind'], item['state'], item['connected'], item['places']) for item in listed] == [('slack', 'not_connected', False, []), ('linear', 'not_connected', False, [])]


@pytest.mark.parametrize('kind', ['slack', 'linear'])
def test_a_service_that_is_not_connected_says_so(client: TestClient, workspace: dict, kind: str) -> None:
    answers = [client.patch(f'{ROOT}/{kind}', json={'paused': True}), client.post(f'{ROOT}/{kind}/test'), client.get(f'{ROOT}/{kind}/places'), client.delete(f'{ROOT}/{kind}')]

    assert [(answer.status_code, answer.json()['error']['code']) for answer in answers] == [(409, 'integration_not_connected')] * 4
    assert client.get(f'{ROOT}/{kind}/questions').json() == []


def test_agents_do_not_reach_it(client: TestClient, workspace: dict) -> None:
    headers = bearer(issue_token(client, preset='full_access')[0])

    assert client.get(ROOT, headers=headers).status_code == 403
    assert client.post(f'{ROOT}/linear/issues', json={'finding_id': 1, 'team_id': 't', 'title': 'x', 'description': ''}, headers=headers).status_code == 403
