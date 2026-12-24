"""
Deleting chosen flows: one flow (`DELETE /vaults/{id}/flows/{flow_id}`)
and batches (`POST /vaults/{id}/flows/delete`), vault isolation, the
annotations and WebSocket frames that go with them, attacks built from a
deleted flow, the `proxy.flows.deleted` event and the MCP policy (always
refused for agents).
"""

import json

import pytest

from fastapi.testclient import TestClient

from app.core.exceptions import PermissionDeniedError
from app.mcp.guards import refuse_workstation_control
from tests.agent_support import issue_token
from tests.annotations_support import annotate, seed_flows, tag, target, two_vaults, vault_url
from tests.capture_support import stored_flows
from tests.intruder_support import create
from tests.payloads_support import events
from tests.test_mcp import rpc, tool
from tests.websocket_support import count_frames, count_sessions, seed_session


def delete_batch(client: TestClient, vault_id: int, ids: list, status: int = 200) -> dict:
    """
    Delete a batch of flows; the status must match.
    """

    response = client.post(f'{vault_url(vault_id)}/flows/delete', json={'ids': ids})

    assert response.status_code == status, response.text

    return response.json()


def test_delete_one_flow(client: TestClient) -> None:
    """
    A single delete removes the flow only and answers with its id; a
    second delete of the same flow is a 404.
    """

    vault_id, _ = two_vaults(client)
    ids = seed_flows(client, vault_id, [{'path': f'/{index}'} for index in range(3)])

    response = client.delete(f'{vault_url(vault_id)}/flows/{ids[1]}')

    assert response.status_code == 200 and response.json() == {'deleted': 1, 'ids': [ids[1]], 'kept': []}
    assert [flow.id for flow in stored_flows(client, vault_id)] == [ids[0], ids[2]]
    assert client.get(f'{vault_url(vault_id)}/flows/{ids[1]}').status_code == 404
    assert client.delete(f'{vault_url(vault_id)}/flows/{ids[1]}').status_code == 404


def test_delete_batch_ignores_unknown_and_repeated_ids(client: TestClient) -> None:
    """
    A batch deletes the vault's flows among the ids, once each, and lists
    them ascending; unknown ids are ignored.
    """

    vault_id, _ = two_vaults(client)
    ids = seed_flows(client, vault_id, [{} for _ in range(5)])

    result = delete_batch(client, vault_id, [ids[3], ids[0], ids[3], 999_999])

    assert result == {'deleted': 2, 'ids': [ids[0], ids[3]], 'kept': []}
    assert [flow.id for flow in stored_flows(client, vault_id)] == [ids[1], ids[2], ids[4]]


def test_delete_batch_bounds(client: TestClient) -> None:
    """
    A batch needs one to 1000 positive ids; an unknown vault is a 404.
    """

    vault_id, _ = two_vaults(client)

    delete_batch(client, vault_id, [], status=422)
    delete_batch(client, vault_id, list(range(1, 1002)), status=422)
    delete_batch(client, vault_id, [0], status=422)
    delete_batch(client, 999_999, [1], status=404)

    assert delete_batch(client, vault_id, list(range(1, 1001))) == {'deleted': 0, 'ids': [], 'kept': []}


def test_vaults_are_isolated(client: TestClient) -> None:
    """
    Another vault's flow is a 404 on the single route and ignored by a
    batch; it stays stored.
    """

    first, second = two_vaults(client)
    mine = seed_flows(client, first, [{}])
    theirs = seed_flows(client, second, [{}, {}])

    assert client.delete(f'{vault_url(first)}/flows/{theirs[0]}').status_code == 404
    assert delete_batch(client, first, [*theirs, *mine]) == {'deleted': 1, 'ids': mine, 'kept': []}
    assert [flow.id for flow in stored_flows(client, second)] == theirs


def test_annotations_and_frames_go_with_the_flows(client: TestClient) -> None:
    """
    Notes, bookmarks and tag links of deleted flows are removed in the
    same transaction; a WebSocket session loses its summary and frames;
    the flows kept keep theirs.
    """

    vault_id, _ = two_vaults(client)
    ids = seed_flows(client, vault_id, [{}, {}])
    marker = tag(client, vault_id, 'login')
    frames = [{'direction': 'client', 'opcode': 1, 'payload': b'hi'}, {'direction': 'server', 'opcode': 1, 'payload': b'yo'}]
    socket = seed_session(client, vault_id, frames)
    kept = seed_session(client, vault_id, frames)

    for flow_id in (*ids, socket):
        annotate(client, vault_id, 'flow', flow_id, note='look', bookmarked=True, tag_ids=[marker['id']])

    assert count_frames(client) == 4 and count_sessions(client) == 2

    delete_batch(client, vault_id, [ids[0], socket])

    listed = client.get(f'{vault_url(vault_id)}/annotations', params={'kind': 'flow'}).json()

    assert sorted(item['object_id'] for item in listed) == [ids[1]]
    assert count_frames(client, socket) == 0 and count_frames(client, kept) == 2 and count_sessions(client) == 1
    assert client.get(f'{vault_url(vault_id)}/tags').json()[0]['count'] == 1


def test_attacks_lose_the_reference_to_a_deleted_flow(client: TestClient) -> None:
    """
    An attack built from a deleted flow keeps its template and endpoint
    and loses only `source_flow_id`; attacks of other flows keep theirs.
    """

    vault_id, _ = two_vaults(client)
    doomed, kept = seed_flows(client, vault_id, [{'path': '/a'}, {'path': '/b'}])
    orphan = create(client, vault_id, None, flow_id=doomed)
    other = create(client, vault_id, None, flow_id=kept)

    client.delete(f'{vault_url(vault_id)}/flows/{doomed}')

    after = client.get(f'{vault_url(vault_id)}/attacks/{orphan["id"]}').json()

    assert after['source_flow_id'] is None
    assert after['template'] == orphan['template'] and after['host'] == orphan['host']
    assert client.get(f'{vault_url(vault_id)}/attacks/{other["id"]}').json()['source_flow_id'] == kept


def test_one_event_per_delete(client: TestClient) -> None:
    """
    A delete that removed flows is announced once with the vault and the
    ids; a delete that removed nothing is not announced.
    """

    vault_id, _ = two_vaults(client)
    ids = seed_flows(client, vault_id, [{}, {}, {}])

    subscription = client.app.state.container.bus.subscribe()

    delete_batch(client, vault_id, ids[:2])
    delete_batch(client, vault_id, ids[:2])
    client.delete(f'{vault_url(vault_id)}/flows/{ids[2]}')

    announced = [event for event in events(client, subscription) if event['type'] == 'proxy.flows.deleted']
    subscription.close()

    assert [event['data'] for event in announced] == [
        {'vault_id': vault_id, 'ids': ids[:2]},
        {'vault_id': vault_id, 'ids': [ids[2]]},
    ]
    assert all(event['vault_id'] == vault_id for event in announced)


def test_agents_delete_flows_only_with_the_delete_grant(client: TestClient) -> None:
    """
    `flow_delete` is destructive and needs http_evidence.delete: a
    Research assistant is refused and nothing is deleted; Full access
    deletes.
    """

    vault_id, _ = two_vaults(client)
    ids = seed_flows(client, vault_id, [{}, {}])
    assistant, _token = issue_token(client, preset='research_assistant')
    refused = rpc(client, 'tools/call', {'name': 'flow_delete', 'arguments': {'vault_id': vault_id, 'ids': ids}}, token=assistant).json()['result']

    assert json.loads(refused['content'][0]['text'])['error']['code'] == 'permission_denied'
    assert [flow.id for flow in stored_flows(client, vault_id)] == ids

    assert tool(client, 'flow_delete', vault_id=vault_id, ids=ids[:1])['deleted'] == 1
    assert [flow.id for flow in stored_flows(client, vault_id)] == ids[1:]


def test_agent_requests_cannot_reach_the_batch_delete() -> None:
    """
    Replay, intercept edits and agent attacks cannot send a batch delete
    to the workstation's own API on a loopback address.
    """

    for url in ('http://127.0.0.1:8000/api/v1/vaults/1/flows/delete', 'http://localhost:8000/api/v1/vaults/3/flows/delete/'):
        with pytest.raises(PermissionDeniedError):
            refuse_workstation_control(url, '/api/v1')

    refuse_workstation_control('https://target.test/api/v1/vaults/1/flows/delete', '/api/v1')


def test_evidence_of_a_finding_outlives_every_delete(client: TestClient, vault: dict) -> None:
    """
    A request linked to a finding, and its annotation, survive a single
    delete, a batch and clearing the history; unlinked, it can go.
    """

    vault_id = vault['id']
    base = vault_url(vault_id)
    host = target(client, vault_id, '127.0.0.1')
    finding = client.post(f'{base}/findings', json={'target_id': host['id'], 'title': 'IDOR', 'severity': 'high'}).json()
    proof, other, third = seed_flows(client, vault_id, [{'path': '/orders/1'}, {}, {}])
    links = f'{base}/findings/{finding["id"]}/requests'

    for flow_id in (proof, third):
        annotate(client, vault_id, 'flow', flow_id, bookmarked=True)

    assert client.post(links, json={'flow_id': proof}).status_code in (200, 201)

    refused = client.delete(f'{base}/flows/{proof}')

    assert refused.status_code == 409 and 'evidence of a finding' in refused.text
    assert delete_batch(client, vault_id, [proof, other]) == {'deleted': 1, 'ids': [other], 'kept': [proof]}
    assert client.delete(f'{base}/flows').json() == {'deleted': 1, 'kept': 1}

    assert [flow.id for flow in stored_flows(client, vault_id)] == [proof]
    assert [item['object_id'] for item in client.get(f'{base}/annotations').json()] == [proof]
    assert [(row['flow_id'], row['intact']) for row in client.get(links).json()] == [(proof, True)]

    assert client.delete(f'{links}/{proof}').status_code in (200, 204)
    assert client.delete(f'{base}/flows').json() == {'deleted': 1, 'kept': 0}
