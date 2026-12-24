"""
Agents that work together: the phases in order, claims that must rest on
real requests, a verifier who sees only the claim, ceilings no grant can
lift, messages, stopping, and the agents' settings.
"""

import asyncio
import json

from typing import Any, Dict, List

from fastapi.testclient import TestClient

from app.agents.providers.types import DoneEvent, TextDelta, ToolCall, ToolCallEvent, UsageEvent
from tests.annotations_support import seed_flows
from tests.provider_support import BRIDGE, ScriptedAdapter, create_provider, install, set_grants, vault_of, wait_for


def say(text: str) -> List[Any]:
    return [TextDelta(text), UsageEvent(10, 5), DoneEvent()]


def call(name: str, **arguments: Any) -> List[Any]:
    return [ToolCallEvent(ToolCall(f'call-{name}', name, arguments)), UsageEvent(10, 5), DoneEvent()]


class Team(ScriptedAdapter):
    """
    A model that answers by who it is asked to be.
    """

    def __init__(self, scripts: Dict[str, List[List[Any]]]):
        super().__init__([])

        self.scripts = {duty: list(rounds) for duty, rounds in scripts.items()}
        self.seen: Dict[str, List[Any]] = {}

    async def events(self, request: Any):
        duty = next(duty for duty in ('coordinator', 'researcher', 'verifier', 'reporter') if f'the {duty} of a team' in request.system)
        self.seen.setdefault(duty, []).append(request)
        rounds = self.scripts.get(duty, [])

        for item in rounds.pop(0) if rounds else say(f'{duty} done'):
            if isinstance(item, asyncio.Event):
                await item.wait()
            else:
                yield item


def model(client: TestClient, scripts: Dict[str, List[List[Any]]]) -> Team:
    install(client, [])
    team = Team(scripts)
    client.app.state.container.providers.state.adapter_factory = lambda _kind, _config: team

    return team


def claim(flow_id: int, title: str = 'Any user can read any invoice') -> List[Any]:
    return call('claim_submit', title=title, detail='The id is not checked.', severity='high', steps='GET /invoices/2 as alice', evidence=[{'kind': 'flow', 'id': flow_id}])


def start(client: TestClient, vault_id: int, provider: dict, **fields: Any) -> dict:
    response = client.post(f'/api/v1/vaults/{vault_id}/team/runs', json={'goal': 'Find access problems', 'provider_id': provider['id'], 'confirm_sharing': True, **fields})

    assert response.status_code == 201, response.text

    return response.json()


def ended(client: TestClient, vault_id: int, run_id: int) -> dict:
    def look() -> Any:
        run = client.get(f'/api/v1/vaults/{vault_id}/team/runs/{run_id}').json()

        return run if run['status'] != 'running' else None

    return wait_for(look, timeout=25)


def test_a_goal_goes_through_every_phase(client: TestClient) -> None:
    vault_id, provider = vault_of(client, 'Shop'), create_provider(client)
    set_grants(client, provider['id'], preset='full_access')
    flow = seed_flows(client, vault_id, [{'host': 'shop.test', 'path': '/invoices/2'}])[0]

    team = model(client, {
        'coordinator': [call('team_assign', tasks=[{'agent': 'Researcher', 'title': 'Invoices', 'brief': 'Can alice read bob?'}]), say('Covered')],
        'researcher':  [claim(9999), claim(flow), say('Found one [[flow:1]]')],
        'verifier':    [call('claim_verdict', verdict='confirmed', reason='Saw it', evidence=[{'kind': 'flow', 'id': flow}])],
        'reporter':    [say('One problem: invoices.')],
    })
    run = ended(client, vault_id, start(client, vault_id, provider)['id'])

    assert run['status'] == 'completed', (run['error'], [(step['kind'], step['error']) for step in run['steps']])
    assert [step['kind'] for step in run['steps']] == ['plan', 'research', 'review', 'verify', 'report']
    assert run['report'] == 'One problem: invoices.' and run['tokens'] == 15 * 7 and run['confirmed'] == 1
    assert [(item['state'], item['reason']) for item in run['claims']] == [('confirmed', 'Saw it')]
    assert 'Not in this workspace: flow 9999' in team.seen['researcher'][1].messages[-1].text

    checked = '\n'.join(message.text or '' for message in team.seen['verifier'][0].messages)

    assert 'Can alice read bob' not in checked and 'GET /invoices/2 as alice' in checked

    def names(duty: str) -> set:
        return {spec.name for spec in team.seen[duty][0].tools}

    assert 'claim_verdict' in names('verifier') and 'team_board' not in names('verifier') and 'claim_submit' not in names('verifier')
    assert 'repeater_send' in names('researcher') and not names('reporter') & {'repeater_send', 'finding_create', 'browser_act'}

    recorded = client.post(f'/api/v1/vaults/{vault_id}/team/runs/{run["id"]}/claims/{run["claims"][0]["id"]}/finding')

    assert recorded.status_code == 201, recorded.text
    assert client.post(f'/api/v1/vaults/{vault_id}/team/runs/{run["id"]}/claims/{run["claims"][0]["id"]}/finding').json() == recorded.json()

    rows = client.get('/api/v1/connections/activity', params={'limit': 200}).json()['items']

    assert any(row['operation'] == 'claim_verdict' and row['object_refs']['team_run_id'] == run['id'] for row in rows)
    assert client.get(f'{BRIDGE}/conversations', params={'vault_id': vault_id}).json()['items'] == []


def test_a_verifier_who_will_not_decide_leaves_it_unproven(client: TestClient) -> None:
    vault_id, provider = vault_of(client, 'Shop'), create_provider(client)
    flow = seed_flows(client, vault_id, [{'host': 'shop.test'}])[0]
    team = model(client, {'coordinator': [call('team_assign', tasks=[{'agent': 'Nobody', 'title': 'x', 'brief': 'x'}])], 'researcher': [claim(flow), say('Done')]})
    run = ended(client, vault_id, start(client, vault_id, provider)['id'])

    assert run['status'] == 'completed' and run['claims'][0]['state'] == 'inconclusive'
    assert len(team.seen['verifier']) == 2 and 'claim_verdict' in team.seen['verifier'][1].messages[-1].text
    assert 'cannot take a task' in team.seen['coordinator'][1].messages[-1].text


def test_agents_ask_and_the_user_steers(client: TestClient) -> None:
    vault_id, provider = vault_of(client, 'Shop'), create_provider(client)
    gate = client.portal.call(lambda: asyncio.sleep(0, asyncio.Event()))
    second = client.post('/api/v1/team/agents', json={'name': 'Auth expert', 'duty': 'researcher', 'about': 'Sign-in and sessions', 'skills': ['some-skill'], 'prompt': 'Be brief.'})

    assert second.status_code == 201, second.text

    ids = {item['name']: item['id'] for item in client.get('/api/v1/team/agents').json()}
    team = model(client, {'researcher': [call('team_ask', agent='Verifier', question='?'), [gate, *call('team_board')]]})
    run = start(client, vault_id, provider, agents=[ids['Auth expert']])

    wait_for(lambda: len(team.seen.get('researcher', [])) == 2)
    said = client.post(f'/api/v1/vaults/{vault_id}/team/runs/{run["id"]}/messages', json={'text': 'Look at the reset flow'})

    assert said.status_code == 200 and client.post(f'/api/v1/vaults/{vault_id}/team/runs/{run["id"]}/messages', json={'text': 'x', 'to': 'Ghost'}).status_code == 422

    client.portal.call(lambda: asyncio.sleep(0, gate.set()))
    done = ended(client, vault_id, run['id'])

    assert done['status'] == 'completed', done
    assert 'some-skill' in team.seen['researcher'][0].system and 'Be brief.' in team.seen['researcher'][0].system
    assert 'Nobody is called Verifier' in team.seen['researcher'][1].messages[-1].text
    assert any(message.role == 'user' and 'The user says: Look at the reset flow' in message.text for message in team.seen['researcher'][2].messages)


def test_stop_ends_the_turns_and_keeps_the_board(client: TestClient) -> None:
    vault_id, provider = vault_of(client, 'Shop'), create_provider(client)
    gate = client.portal.call(lambda: asyncio.sleep(0, asyncio.Event()))
    team = model(client, {'coordinator': [[gate, *say('x')]]})
    run = start(client, vault_id, provider)

    wait_for(lambda: team.seen.get('coordinator'))

    assert client.post(f'/api/v1/vaults/{vault_id}/team/runs', json={'goal': 'Other', 'provider_id': provider['id']}).status_code == 409

    stopped = client.post(f'/api/v1/vaults/{vault_id}/team/runs/{run["id"]}/stop').json()

    assert stopped['status'] == 'stopped' and stopped['steps'][0]['status'] == 'stopped'
    assert client.app.state.container.providers.state.turns == {}

    team.scripts['coordinator'] = [[gate, *say('x')]]
    again = start(client, vault_id, provider)
    wait_for(lambda: len(team.seen['coordinator']) == 2)
    client.post('/api/v1/system/halt', json={'reason': 'stop'})

    assert client.get(f'/api/v1/vaults/{vault_id}/team/runs/{again["id"]}').json()['status'] == 'stopped'
    assert client.delete(f'/api/v1/vaults/{vault_id}/team/runs/{run["id"]}').status_code == 204

    client.post('/api/v1/system/resume')


def test_tokens_run_out_before_checking_does(client: TestClient) -> None:
    vault_id, provider = vault_of(client, 'Shop'), create_provider(client)
    flow = seed_flows(client, vault_id, [{'host': 'shop.test'}])[0]
    heavy = claim(flow)
    heavy[1] = UsageEvent(13_000, 0)
    team = model(client, {'researcher': [heavy, call('team_board'), say('Out of tokens, one claim in')], 'verifier': [call('claim_verdict', verdict='refuted', reason='Public')]})
    ids = {item['name']: item['id'] for item in client.get('/api/v1/team/agents').json()}
    run = ended(client, vault_id, start(client, vault_id, provider, token_limit=20_000, agents=[ids['Researcher'], ids['Verifier'], ids['Reporter']])['id'])

    assert run['steps'][0]['result'] == 'Out of tokens, one claim in' and 'Your tokens are used up' in team.seen['researcher'][1].messages[-1].text
    assert 'flow_list' in {spec.name for spec in team.seen['researcher'][0].tools} and 'flow_list' not in {spec.name for spec in team.seen['researcher'][1].tools}
    assert run['claims'][0]['state'] == 'refuted' and run['report'] == 'reporter done', run


def test_agents_can_be_made_changed_and_removed(client: TestClient) -> None:
    base = '/api/v1/team/agents'
    starters = client.get(base).json()

    assert [item['name'] for item in starters] == ['Coordinator', 'Researcher', 'Verifier', 'Reporter']
    assert client.post(base, json={'name': 'researcher'}).status_code == 422 and client.post(base, json={'name': 'Everyone'}).status_code == 422

    changed = client.patch(f'{base}/{starters[1]["id"]}', json={'name': 'Mira', 'icon': 'bug', 'duty': 'reporter', 'access': 'test'}).json()

    assert (changed['name'], changed['icon'], changed['access']) == ('Mira', 'bug', 'read')
    assert client.delete(f'{base}/{starters[3]["id"]}').status_code == 204

    restored = client.post(f'{base}/restore').json()

    assert sorted(item['name'] for item in restored) == ['Coordinator', 'Reporter', 'Researcher', 'Verifier'] and json.dumps(restored)
