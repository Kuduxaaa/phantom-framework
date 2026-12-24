"""
Changing a workspace's scope re-flags the history already stored.
"""

from fastapi.testclient import TestClient

from tests.test_body_export import Lab, lab, replay  # noqa: F401


def test_scope_change_reflags_history(client: TestClient, workspace: dict, lab: Lab) -> None:
    """
    Flows captured in scope become out of scope when the host leaves the
    scope, and come back when it returns; host summaries follow.
    """

    flow = replay(client, workspace, f'{lab.url}/plain')

    assert flow['in_scope'] is True

    base = '/api/v1'

    assert client.patch(f'{base}/workspace', json={'scope_rules': {'in': ['example.com'], 'out': []}}).status_code == 200
    assert client.get(f'{base}/flows/{flow["id"]}').json()['in_scope'] is False
    assert client.get(f'{base}/flows/hosts').json()[0]['in_scope'] is False

    assert client.patch(f'{base}/workspace', json={'scope_rules': {'in': ['127.0.0.0/8'], 'out': []}}).status_code == 200
    assert client.get(f'{base}/flows/{flow["id"]}').json()['in_scope'] is True
    assert client.get(f'{base}/flows', params={'in_scope': 'true'}).json()[0]['id'] == flow['id']


def test_a_port_in_scope_leaves_other_ports_out(client: TestClient, workspace: dict, lab: Lab) -> None:
    """
    `host:port` keeps only the flows to that port in scope, and only that
    port can be sent to.
    """

    flow = replay(client, workspace, f'{lab.url}/plain')
    base = '/api/v1'
    port = flow['port']

    def scoped_to(number: int) -> bool:
        assert client.patch(f'{base}/workspace', json={'scope_rules': {'in': [f'127.0.0.1:{number}'], 'out': []}}).status_code == 200

        return client.get(f'{base}/flows/{flow["id"]}').json()['in_scope']

    assert scoped_to(port) is True
    assert scoped_to(port + 1) is False
    assert client.post(f'{base}/replay', json={'method': 'GET', 'url': f'{lab.url}/plain', 'headers': []}).status_code == 422
