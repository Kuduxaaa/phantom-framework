"""
The Intruder MCP tools: an agent runs an attack end to end with results
redacted by the MCP policy, agent quotas, the user-only preview mode,
the workstation guard on every request, and masked placeholders refused.
"""

import json

from fastapi.testclient import TestClient

from tests.intruder_support import API, action, create, finished, target_server, template, wait_for
from tests.payloads_support import append, create as create_collection
from tests.test_intruder_api import seed_flow
from tests.test_mcp import tool, tool_error
from tests.websocket_support import TOKEN


def agent_attack(client: TestClient, vault: dict, target, **fields) -> dict:
    """
    Create an attack through MCP.
    """

    options = {'rate': 10, 'baseline': False, **fields.pop('options', {})}
    arguments = {'vault_id': vault['id'], 'scheme': 'http', 'host': '127.0.0.1', 'port': target.port, 'options': options, **fields}

    return tool(client, 'attack_create', **arguments)


def test_agent_runs_an_attack_with_redacted_results(client: TestClient, vault: dict) -> None:
    """
    Create, estimate, start, poll and read: the stored template keeps the
    credential (it is sent), every result handed to the agent masks it.
    """

    with target_server() as target:
        created = agent_attack(
            client, vault, target,
            template     = template('/§a§', headers=[f'Authorization: Bearer {TOKEN}']),
            payload_sets = [{'source': {'kind': 'list', 'values': ['plain', TOKEN]}}],
            matchers     = [{'kind': 'status', 'values': [200], 'id': 'ok'}],
        )

        estimate = tool(client, 'attack_estimate', vault_id=vault['id'], attack_id=created['id'])
        started = tool(client, 'attack_start', vault_id=vault['id'], attack_id=created['id'])
        finished(client, vault['id'], created['id'])

        state = tool(client, 'attack_get', vault_id=vault['id'], attack_id=created['id'])
        page = tool(client, 'attack_results', vault_id=vault['id'], attack_id=created['id'], matched=True)
        detail = tool(client, 'attack_result_get', vault_id=vault['id'], attack_id=created['id'], index=1, max_body_chars=40)
        denied = tool_error(client, 'attack_results', vault_id=vault['id'], attack_id=created['id'], reveal_secrets=True)

        sent = [dict(item['headers']).get('Authorization') for item in target.received]

    assert created['actor'] == 'agent' and created['status'] == 'draft' and created['redacted'] is True
    assert TOKEN not in json.dumps(created) and 'Authorization: Bearer ••••' in created['template']
    assert estimate['total'] == 2 and estimate['quota'] == {'max_requests': 10000, 'max_rate': 10.0, 'agent': True}
    assert started['status'] == 'running' and state['status'] == 'completed' and state['matched'] == 2
    assert [item['payloads'][0]['value'] for item in page['items']][0] == 'plain' and page['redacted'] is True
    assert TOKEN not in json.dumps(page) and TOKEN not in json.dumps(detail)
    assert detail['response_body']['clipped'] and len(detail['response_body']['content']) == 40
    assert sent == [f'Bearer {TOKEN}', f'Bearer {TOKEN}']
    assert denied['code'] == 'permission_denied'


def test_agent_quotas_apply_to_whoever_starts(client: TestClient, vault: dict) -> None:
    """
    An agent may not start more than 10,000 requests or more than 10 per
    second, including an attack the user created; the user may.
    """

    with target_server() as target:
        large = agent_attack(client, vault, target, template=template('/§a§'), payload_sets=[{'source': {'kind': 'null', 'count': 10_001}}])
        fast = create(client, vault['id'], target, template=template('/§a§'), payload_sets=[{'source': {'kind': 'null', 'count': 1}}], options={'rate': 20})

        too_many = tool_error(client, 'attack_start', vault_id=vault['id'], attack_id=large['id'])
        too_fast = tool_error(client, 'attack_start', vault_id=vault['id'], attack_id=fast['id'])
        estimate = tool(client, 'attack_estimate', vault_id=vault['id'], attack_id=large['id'])

        action(client, vault['id'], fast['id'], 'start')
        finished(client, vault['id'], fast['id'])

    assert too_many['code'] == 'invalid_value' and too_many['details']['total'] == 10_001
    assert too_fast['code'] == 'invalid_value' and 'at most 10 requests per second' in too_fast['message']
    assert not estimate['can_start'] and len(target.received) == 1


def test_preview_mode_lets_agents_create_and_estimate_only(client: TestClient, vault: dict) -> None:
    """
    With `intruder.agents = preview`, start is refused for agents while
    create and estimate work; the user still starts the attack.
    """

    client.put(f'{API}/settings/intruder', json={'agents': 'preview'})

    with target_server() as target:
        created = agent_attack(client, vault, target, template=template('/§a§'), payload_sets=[{'source': {'kind': 'list', 'values': ['x']}}])
        estimate = tool(client, 'attack_estimate', vault_id=vault['id'], attack_id=created['id'])
        refused = tool_error(client, 'attack_start', vault_id=vault['id'], attack_id=created['id'])

        action(client, vault['id'], created['id'], 'start')
        done = finished(client, vault['id'], created['id'])

    assert estimate['can_start'] and refused['code'] == 'permission_denied'
    assert refused['details'] == {'setting': 'intruder.agents'}
    assert done['status'] == 'completed'


def test_agent_pause_and_cancel(client: TestClient, vault: dict) -> None:
    """
    An agent pauses and cancels its attack.
    """

    with target_server() as target:
        created = agent_attack(
            client, vault, target, template=template('/slow?ms=200&i=§0§'),
            payload_sets=[{'source': {'kind': 'numbers', 'start': 0, 'stop': 40}}], options={'rate': 10, 'concurrency': 1},
        )

        tool(client, 'attack_start', vault_id=vault['id'], attack_id=created['id'])
        wait_for(client, vault['id'], created['id'], lambda item: item['sent'] >= 1)

        paused = tool(client, 'attack_pause', vault_id=vault['id'], attack_id=created['id'])
        cancelled = tool(client, 'attack_cancel', vault_id=vault['id'], attack_id=created['id'])
        done = finished(client, vault['id'], created['id'])

    assert paused['status'] == 'paused' and cancelled['status'] == 'cancelled' and done['sent'] < 41


def test_agent_requests_never_reach_the_workstation_controls(client: TestClient, vault: dict) -> None:
    """
    Every request of an agent's attack is checked: settings and MCP paths
    on a loopback address are refused, dot segments and percent-encoding
    included; other paths are sent.
    """

    with target_server() as target:
        created = agent_attack(
            client, vault, target, template=template('/§p§'),
            payload_sets=[{'source': {'kind': 'list', 'values': ['fine', 'api/v1/settings/intruder', 'x/../api/v1/settings/redaction', '%6dcp', 'api/v1/mcp']}}],
        )

        tool(client, 'attack_start', vault_id=vault['id'], attack_id=created['id'])
        finished(client, vault['id'], created['id'])

        page = tool(client, 'attack_results', vault_id=vault['id'], attack_id=created['id'])
        paths = target.paths()

    assert paths == ['/fine']
    assert [item['sent'] for item in page['items']] == [True, False, False, False, False]
    assert all("workstation's own API" in item['error'] for item in page['items'][1:])


def test_masked_placeholders_and_captured_payloads(client: TestClient, vault: dict) -> None:
    """
    A template or payload carrying a redaction placeholder is refused; a
    payload lifted from captured traffic is masked whole for the agent.
    """

    masked = tool_error(
        client, 'attack_create', vault_id=vault['id'], scheme='http', host='127.0.0.1', port=80,
        template=template('/§a§', headers=['Cookie: sid=•••••••• (cookie, 6 chars)']),
    )

    in_payload = tool_error(
        client, 'attack_create', vault_id=vault['id'], scheme='http', host='127.0.0.1', port=80, template=template('/§a§'),
        payload_sets=[{'source': {'kind': 'list', 'values': ['•••••••• (Bearer, 12 chars)']}}],
    )

    flow_id = seed_flow(client, vault['id'])
    collection = create_collection(client, 'Lifted', vault['id'])
    append(client, collection, ['sid=s3cr3t'], vault['id'], source={'kind': 'flow', 'id': flow_id, 'part': 'request'})

    with target_server() as target:
        attack = create(client, vault['id'], target, template=template('/§x§'), payload_sets=[{'source': {'kind': 'collection', 'collection_id': collection['id']}}])
        action(client, vault['id'], attack['id'], 'start')
        finished(client, vault['id'], attack['id'])

    page = tool(client, 'attack_results', vault_id=vault['id'], attack_id=attack['id'])
    detail = tool(client, 'attack_result_get', vault_id=vault['id'], attack_id=attack['id'], index=0)

    assert masked['code'] == 'invalid_value' and in_payload['code'] == 'invalid_value'
    assert page['items'][0]['payloads'][0]['value'] == '•••••••• (captured, 10 chars)'
    assert page['items'][0]['url'].endswith('/•••••••• (captured, 10 chars)')
    assert 's3cr3t' not in json.dumps(page) and 's3cr3t' not in json.dumps(detail)
    assert json.loads(detail['response_body']['content'])['path'] == '/•••••••• (captured, 10 chars)'


def test_agent_attacks_stay_in_their_vault(client: TestClient, vault: dict) -> None:
    """
    An attack of another vault is not found through MCP.
    """

    other = client.post(f'{API}/vaults', json={'name': 'Other', 'target_domain': '127.0.0.1'}).json()

    with target_server() as target:
        created = agent_attack(client, vault, target, template=template('/§a§'), payload_sets=[{'source': {'kind': 'null', 'count': 1}}])

    for name in ('attack_get', 'attack_estimate', 'attack_start', 'attack_results'):
        assert tool_error(client, name, vault_id=other['id'], attack_id=created['id'])['code'] == 'not_found'
