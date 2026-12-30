"""
Stored plans carried out by a model (`app/runtime/plan_drive.py`): only
what Phantom repeated itself counts, each result is stored as it comes,
a stop, a limit or a restart leaves nothing active, and only the user
starts a run, for a conversation they agreed to share.
"""

import asyncio
import json

from dataclasses import replace
from pathlib import Path
from typing import Any, Callable, Dict, Iterator, List, Optional

import pytest

from fastapi.testclient import TestClient

from app.core.agents.context import agent_call
from app.core.agents.permissions import GrantSet
from app.core.agents.principal import Principal, PrincipalKind
from app.core.exceptions import InvalidStateError, InvalidValueError, PermissionDeniedError, PhantomError
from app.core.plan import Outcome
from app.core.plan.dispatcher import StepResult
from app.runtime.plan_drive import ObjectiveRole, PlanLimits, Run
from app.runtime.provider_state import TurnHandle
from tests.provider_support import approvals, conversation, create_provider, install, set_grants, tasks, wait_for
from tests.scan_lab import Lab, serving
from tests.test_scan_research import call, say, shop


PLANS = '/api/v1/operation-plans'


@pytest.fixture
def lab() -> Iterator[Lab]:
    with serving(Lab(mode='shop'), shop) as running:
        yield running


class Desk:
    """
    A workspace with a target, a model and a conversation to plan in.
    """

    def __init__(self, client: TestClient, lab: Lab, rounds: Optional[List[Any]] = None, preset: str = 'full_access', confirm: bool = True):
        self.client, self.lab = client, lab
        self.provider = create_provider(client)
        set_grants(client, self.provider['id'], preset=preset)
        self.model = install(client, rounds or [])
        self.target = client.post('/api/v1/targets', json={'identifier': '127.0.0.1'}).json()['id']
        self.conversation = conversation(client, self.provider, confirm)['id']
        self.runtime = client.app.state.container.plan_drive

    def url(self, path: str = '/') -> str:
        return f'{self.lab.url}{path}'

    def plan(self, *objectives: dict, **fields: Any) -> int:
        body = {'objectives': list(objectives), 'target_id': self.target, 'conversation_id': self.conversation, **fields}
        response = self.client.post(PLANS, json=body)

        assert response.status_code == 201, response.text

        return response.json()['id']

    def start(self, plan_id: int, **limits: int) -> Any:
        return self.client.portal.call(lambda: self.runtime.start(plan_id, self.url(), PlanLimits(**limits)))

    def carried(self, plan_id: int, **limits: int) -> Any:
        run = self.start(plan_id, **limits)
        wait_for(lambda: plan_id not in self.runtime.runs, timeout=20)

        return run

    def rows(self, plan_id: int) -> Dict[str, dict]:
        return {row['key']: row for row in self.client.get(f'{PLANS}/{plan_id}').json()['objectives']}

    def facts(self, plan_id: int) -> List[dict]:
        return self.client.get(f'{PLANS}/{plan_id}').json()['facts']

    def proven(self, words: str = 'customer-2', method: str = 'GET', **fields: Any) -> dict:
        return {
            'outcome': 'finding', 'severity': 'high', 'reason': 'Invoice 2 came back without signing in.', **fields,
            'proof': {
                'request': {'method': method, 'url': self.url('/invoices?id=2')},
                'expect':  [{'type': 'status', 'status': [200]}, {'type': 'word', 'words': [words]}],
                'control': {'method': method, 'url': self.url('/invoices?id=1')},
            },
        }

    def stand_in(self, act: Callable[[Any], Any]) -> None:
        """
        Put `act` in the place of the model's turn.
        """

        async def ask(_run: Any, role: Any, _title: str) -> TurnHandle:
            role.principal(Principal(PrincipalKind.AGENT, grants=GrantSet.everything()))
            await act(role)

            return TurnHandle(0, 0, answer='')

        self.runtime.ask = ask


FIND = {'key': 'find', 'title': 'Read another customer\'s invoice', 'produces_fact_ids': ['invoices']}

USE = {'key': 'use', 'title': 'See what else the number opens', 'prereqs': {'required_fact_ids': ['invoices']}}


def test_only_a_proof_phantom_repeated_completes_an_objective(client: TestClient, lab: Lab) -> None:
    desk = Desk(client, lab)
    desk.model.rounds = [
        call('objective_result', **desk.proven(words='not there', facts=['invoices'])),
        call('objective_result', **desk.proven(facts=['invoices'])),
        call('test_send', method='GET', url=desk.url('/orders'), why='See whether orders open'),
        call('objective_result', outcome='no-finding', reason='The page shows nothing of a customer.', evidence=[10_000]),
        say('I am not sure'),
        say('Still not sure'),
    ]
    plan_id = desk.plan(FIND, USE)
    run = desk.carried(plan_id)
    rows = desk.rows(plan_id)

    assert (rows['find']['status'], rows['find']['outcome'], rows['find']['severity']) == ('completed', 'finding', 'high')
    assert (rows['use']['status'], rows['use']['blocked_reason']) == ('blocked', 'agent: the turn ended without a result')
    assert run.ended == 'done' and run.tokens == 90 and run.progress.active == 0

    [fact] = desk.facts(plan_id)
    path = Path(fact['evidence_path'])
    kept = json.loads(path.read_text(encoding='utf-8'))

    assert path.is_relative_to(desk.runtime.evidence_root) and fact['evidence_path'] == rows['find']['evidence_path']
    assert [row['held'] for row in kept['checks']] == [[True] * len(kept['checks'][0]['held']), [True, True, *([False] * len(kept['controls']))]] and len(kept['repeats']) == 2

    assert "word check did not find 'not there'" in desk.model.requests[1].messages[-1].text
    assert 'Invoice 2 came back' in desk.model.requests[2].messages[0].text, 'the next objective starts from what was proven'
    assert 'Not a request of this run' in desk.model.requests[4].messages[-1].text
    assert {spec.name for spec in desk.model.requests[0].tools}.isdisjoint({'scan_start', 'repeater_send', 'operation_plan_update_objective'})


def test_a_claim_without_phantoms_own_evidence_stays_unconfirmed(client: TestClient, lab: Lab, tmp_path: Path) -> None:
    desk = Desk(client, lab)
    made_up = tmp_path / 'proof.json'
    made_up.write_text('{}')

    async def act(role: Any) -> None:
        role.result = StepResult(Outcome.FINDING, str(made_up), 'critical', (('invoices', str(made_up)),))

    desk.stand_in(act)
    plan_id = desk.plan(FIND, USE)
    desk.carried(plan_id)

    assert desk.rows(plan_id)['find']['blocked_reason'].startswith('unconfirmed:')
    assert desk.facts(plan_id) == [] and lab.requests == []


@pytest.mark.parametrize('decision, sent, status', [('deny', False, 'blocked'), ('approve', True, 'completed')])
def test_a_request_that_changes_data_waits_for_the_user(client: TestClient, lab: Lab, decision: str, sent: bool, status: str) -> None:
    desk = Desk(client, lab)
    desk.model.rounds = [call('objective_result', **desk.proven(method='POST')), call('objective_result', outcome='inconclusive', reason='The user said no.')]
    plan_id = desk.plan(FIND)
    desk.start(plan_id)
    asked = wait_for(lambda: next((item for item in approvals(client) if item['state'] == 'pending'), None))

    assert lab.requests == []

    client.post(f'/api/v1/bridge/approvals/{asked["id"]}', json={'decision': decision}).raise_for_status()
    wait_for(lambda: plan_id not in desk.runtime.runs)

    assert bool(lab.requests) is sent and desk.rows(plan_id)['find']['status'] == status


def test_a_model_that_may_not_test_sends_nothing(client: TestClient, lab: Lab) -> None:
    desk = Desk(client, lab, preset='read_only')
    desk.model.rounds = [call('test_send', method='GET', url=desk.url('/'), why='Look at the start page'), call('objective_result', outcome='inconclusive', reason='Testing is not allowed.')]
    plan_id = desk.plan(FIND)
    desk.carried(plan_id)

    assert lab.requests == [] and desk.rows(plan_id)['find']['blocked_reason'].startswith('inconclusive')


def test_the_emergency_stop_ends_the_running_turn(client: TestClient, lab: Lab) -> None:
    never = asyncio.Event()
    desk = Desk(client, lab, [[never]])
    plan_id = desk.plan(FIND, USE)
    desk.start(plan_id)
    wait_for(lambda: desk.model.requests)

    assert desk.rows(plan_id)['find']['status'] == 'active'

    stopped = client.post('/api/v1/system/halt', json={}).json()['stopped']

    assert stopped['plans'] == 1 and not desk.runtime.runs and not client.app.state.container.providers.state.turns
    assert desk.rows(plan_id)['find']['blocked_reason'] == 'stopped: the emergency stop is on'
    assert tasks(client)[0]['state'] == 'cancelled'

    with pytest.raises(PhantomError, match='emergency stop'):
        desk.start(plan_id)


def test_a_turn_stopped_on_its_own_does_not_end_the_run(client: TestClient, lab: Lab) -> None:
    desk = Desk(client, lab, [[asyncio.Event()], call('objective_result', outcome='inconclusive', reason='Nothing to go on.')])
    plan_id = desk.plan({**FIND, 'priority': 5}, {'key': 'other', 'title': 'Something else'})
    run = desk.start(plan_id)
    wait_for(lambda: desk.model.requests)
    client.post(f'/api/v1/bridge/tasks/{tasks(client)[0]["id"]}/cancel', json={}).raise_for_status()
    wait_for(lambda: plan_id not in desk.runtime.runs)
    rows = desk.rows(plan_id)

    assert run.ended == 'done'
    assert (rows['find']['blocked_reason'], rows['other']['blocked_reason']) == ('stopped: the turn was stopped', 'inconclusive: Nothing to go on.')


def test_limits_are_always_set_and_what_they_cut_off_says_so(client: TestClient, lab: Lab) -> None:
    desk = Desk(client, lab)
    plan_id = desk.plan(*({'key': f'o{number}', 'title': f'Objective {number}'} for number in range(4)))
    desk.model.rounds = [call('objective_result', outcome='inconclusive', reason='Nothing to go on.')]
    run = desk.carried(plan_id, turns=1)
    rows = desk.rows(plan_id)

    assert run.ended == 'budget' and len(desk.model.requests) == 1
    assert [rows[f'o{number}']['blocked_reason'] for number in (1, 2, 3)] == ['budget: the run used its 1 turns'] * 3

    second = desk.plan({'key': 'a', 'title': 'First', 'priority': 5}, {'key': 'b', 'title': 'Second'})
    desk.model.rounds = [call('encode', operation='md5', input='x'), call('encode', operation='md5', input='y'), say()]
    desk.carried(second, tokens=20)
    rows = desk.rows(second)

    assert len(desk.model.requests) == 3, 'the second round is over the limit, so there is no third'
    assert rows['a']['blocked_reason'] == 'agent: The run used its tokens' and rows['b']['blocked_reason'] == 'budget: the run used its 20 tokens'

    for wrong in (0, None):
        with pytest.raises(InvalidValueError):
            PlanLimits(tokens=wrong)


def test_a_run_ends_when_its_time_is_up(client: TestClient, lab: Lab, monkeypatch: pytest.MonkeyPatch) -> None:
    desk = Desk(client, lab)
    plan_id = desk.plan({'key': 'a', 'title': 'First'})
    monkeypatch.setattr(Run, 'late', True)
    run = desk.carried(plan_id)

    assert run.ended == 'budget' and not desk.model.requests
    assert desk.rows(plan_id)['a']['blocked_reason'] == 'budget: the run used its 120 minutes'


def test_a_proof_that_leaves_something_open_stays_unconfirmed(client: TestClient, lab: Lab, monkeypatch: pytest.MonkeyPatch) -> None:
    desk, prove = Desk(client, lab), ObjectiveRole.prove

    async def with_caveat(role: ObjectiveRole, proof: Any) -> Any:
        return replace(await prove(role, proof), caveats=('the page may be public',))

    monkeypatch.setattr(ObjectiveRole, 'prove', with_caveat)
    plan_id = desk.plan({'key': 'a', 'title': 'First'})
    desk.model.rounds = [call('objective_result', **desk.proven()), say()]
    desk.carried(plan_id)
    row = desk.rows(plan_id)['a']

    assert row['status'] == 'blocked' and row['blocked_reason'].startswith('unconfirmed:')


def test_a_restart_leaves_only_what_others_have_active(client: TestClient, lab: Lab) -> None:
    desk = Desk(client, lab, [[asyncio.Event()]])
    plan_id = desk.plan(FIND, {'key': 'mine', 'title': 'Done by hand'})
    client.put(f'{PLANS}/{plan_id}/objectives/mine', json={'status': 'active', 'expected_revision': 1}).raise_for_status()
    desk.start(plan_id)
    wait_for(lambda: desk.model.requests)

    assert client.portal.call(desk.runtime.recover) == 1

    rows = desk.rows(plan_id)

    assert (rows['find']['blocked_reason'], rows['mine']['status']) == ('stopped: Phantom was restarted', 'active')

    client.portal.call(desk.runtime.stop, plan_id)

    assert desk.rows(plan_id)['find']['blocked_reason'] == 'stopped: Phantom was restarted'


def test_only_the_user_starts_a_run_and_only_with_their_consent(client: TestClient, lab: Lab) -> None:
    desk = Desk(client, lab, confirm=False)

    async def by_agent(plan_id: int) -> None:
        with agent_call():
            await desk.runtime.start(plan_id, desk.url())

    with pytest.raises(PermissionDeniedError):
        client.portal.call(by_agent, desk.plan(FIND))

    with pytest.raises(InvalidStateError, match='Confirm what'):
        desk.start(desk.plan(FIND))

    with pytest.raises(InvalidStateError, match='from a conversation'):
        desk.start(desk.plan(FIND, conversation_id=None))

    desk.conversation = conversation(client, desk.provider)['id']

    with pytest.raises(InvalidStateError, match='against a target'):
        desk.start(desk.plan(FIND, target_id=None))

    with pytest.raises(InvalidValueError, match='address of 127.0.0.1'):
        client.portal.call(desk.runtime.start, desk.plan(FIND), 'http://elsewhere.test/')

    assert desk.model.requests == [] and lab.requests == []
