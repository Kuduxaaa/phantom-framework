"""
The finding lifecycle states: suspected and reopened are accepted,
listed and filtered like the others, through REST and MCP.
"""

from fastapi.testclient import TestClient

from tests.annotations_support import finding, target, vault_url
from tests.test_mcp import tool


def test_suspected_and_reopened_are_states(client: TestClient, vault: dict) -> None:
    host = target(client, vault['id'], '127.0.0.1')
    lead = finding(client, vault['id'], host['id'], title='Maybe IDOR')
    back = finding(client, vault['id'], host['id'], title='Stored XSS')
    url = f'{vault_url(vault["id"])}/findings'

    assert client.patch(f'{url}/{lead["id"]}', json={'status': 'suspected'}).json()['status'] == 'suspected'
    assert client.patch(f'{url}/{back["id"]}', json={'status': 'resolved'}).json()['status'] == 'resolved'
    assert tool(client, 'finding_update', vault_id=vault['id'], finding_id=back['id'], status='reopened')['status'] == 'reopened'

    listed = client.get(url, params={'status': 'reopened'}).json()

    assert [row['id'] for row in listed] == [back['id']]
    assert client.patch(f'{url}/{lead["id"]}', json={'status': 'maybe'}).status_code == 422


def test_findings_of_an_unknown_vault_are_not_found(client: TestClient) -> None:
    """
    Listing, exporting or grouping the findings of a vault that does not
    exist answers 404, like every other vault sub-resource.
    """

    assert client.get(f'{vault_url(999999)}/findings').status_code == 404
    assert client.get(f'{vault_url(999999)}/findings/export', params={'format': 'json'}).status_code == 404
    assert client.get(f'{vault_url(999999)}/findings/duplicates').status_code == 404
