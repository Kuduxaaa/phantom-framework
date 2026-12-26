"""
An agent's access control finding is only as sure as its evidence: one
account reading an address is a possibility, two accounts are a proof.
"""

from typing import Any, Dict, List

import pytest

from fastapi.testclient import TestClient

from app.core.agents.presets import FULL_ACCESS
from tests.agent_support import issue_token
from tests.annotations_support import seed_flows, target
from tests.test_agent_permissions import call


API = '/api/v1'


def flows(client: TestClient, *answers: Dict[str, Any]) -> List[int]:
    return seed_flows(client, [
        {'path': '/api/tasks', 'query': 'project=12', 'status_code': answer.get('status', 200), 'request_headers': [['Authorization', f'Bearer {answer["who"]}']] if answer.get('who') else []}
        for answer in answers
    ])


@pytest.fixture
def agent(client: TestClient):
    client.patch(f'{API}/workspace', json={'name': 'Lab', 'target_domain': 'app.test'})
    client.put(f'{API}/agent-approvals/mode', json={'mode': 'allow'})
    token, _issued = issue_token(client, 'Hunter', grants=FULL_ACCESS.to_json())
    host = target(client, 'app.test')['id']

    def record(name: str = 'finding_create', **values: Any) -> Dict[str, Any]:
        return call(client, token, name, **{**({'target_id': host, 'title': 'IDOR in tasks', 'cwe_id': 'CWE-639'} if name == 'finding_create' else {}), **values})

    return record


@pytest.mark.parametrize('answers, confidence', [
    ([{'who': 'dana'}, {'who': 'dana', 'status': 404}, {'status': 401}], 'tentative'),
    ([{'who': 'dana'}, {'who': 'eli', 'status': 403}], 'tentative'),
    ([{'who': 'dana'}, {'who': 'eli'}], 'firm'),
    ([], 'tentative'),
])
def test_a_claim_is_as_sure_as_its_requests(client: TestClient, agent, answers, confidence) -> None:
    created = agent(flow_ids=flows(client, *answers), confidence='firm')

    assert created['confidence'] == confidence, created
    assert ('confidence_note' in created) is (confidence == 'tentative')


def test_it_can_be_raised_once_the_second_account_is_linked(client: TestClient, agent) -> None:
    first, second = flows(client, {'who': 'dana'}, {'who': 'eli'})
    finding = agent(flow_ids=[first])['id']

    assert agent('finding_update', finding_id=finding, confidence='certain')['confidence'] == 'tentative'

    agent('finding_request_link', finding_id=finding, flow_id=second)

    assert agent('finding_update', finding_id=finding, confidence='certain')['confidence'] == 'certain'


def test_a_missing_check_is_shown_by_a_signed_out_answer(client: TestClient, agent) -> None:
    shown = flows(client, {})

    assert agent(title='Tasks need no sign-in', cwe_id='862', flow_ids=shown)['confidence'] == 'firm'
    assert agent(title='IDOR in tasks by id', flow_ids=shown)['confidence'] == 'tentative'


def test_other_findings_and_the_user_are_left_alone(client: TestClient, agent) -> None:
    finding = agent(flow_ids=[])['id']

    assert client.patch(f'{API}/findings/{finding}', json={'confidence': 'certain'}).json()['confidence'] == 'certain'
