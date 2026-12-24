"""
History search and hosts: body text is found whatever its letter case,
and a host is listed once even when only some of its paths are in scope.
"""

from fastapi.testclient import TestClient

from tests.annotations_support import seed_flows
from tests.notes_support import run_sql


def test_body_search_ignores_letter_case(client: TestClient, workspace: dict) -> None:
    (flow_id,) = seed_flows(client, [{'path': '/item'}])
    run_sql(client, 'INSERT INTO flow_blobs (sha256, data, size) VALUES (:sha, :data, :size)', sha='a' * 64, data=b'\x00\xffWelcome Admin', size=15)
    run_sql(client, 'UPDATE proxy_flows SET response_sha = :sha WHERE id = :id', sha='a' * 64, id=flow_id)

    found = lambda text: [flow['id'] for flow in client.get('/api/v1/flows', params={'search': text}).json()]

    assert found('body:"welcome admin"') == found('body:WELCOME') == [flow_id]
    assert found('body:goodbye') == []


def test_a_host_is_listed_once(client: TestClient, workspace: dict) -> None:
    seed_flows(client, [{'path': '/in'}, {'path': '/in'}, {'path': '/out'}])
    run_sql(client, "UPDATE proxy_flows SET in_scope = (path = '/in')")

    hosts = client.get('/api/v1/flows/hosts').json()

    assert [(host['count'], host['in_scope']) for host in hosts] == [(3, True)]
