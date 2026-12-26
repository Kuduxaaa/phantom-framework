"""
Re-testing a finding: its recorded request is sent again, the answer is
compared with the recorded proof, the outcome is kept in the history of
the finding, and the scope still applies.
"""

from typing import Any, Dict
from urllib.request import urlopen

from fastapi.testclient import TestClient

from app.models import Finding
from tests.annotations_support import target, workspace_url


def finding(client: TestClient, match: Dict[str, Any]) -> str:
    """
    A finding a signature recorded with one match; its API address.
    """

    host = target(client, '127.0.0.1')
    created = client.post(f'{workspace_url()}/findings', json={'target_id': host['id'], 'title': 'Reflected XSS'}).json()

    async def store() -> None:
        async with client.app.state.container.session_factory() as session:
            (await session.get(Finding, created['id'])).evidence = {'matches': [match], 'total_matches': 1}
            await session.commit()

    client.portal.call(store)

    return f'{workspace_url()}/findings/{created["id"]}'


def test_the_proof_comes_back(client: TestClient, workspace: dict, lab_server: str) -> None:
    url = finding(client, {'method': 'GET', 'url': f'{lab_server}/?q=<b>phantom</b>', 'status_code': 200, 'reflection': '…<b>phantom</b>…'})
    result = client.post(f'{url}/retest').json()

    assert result['outcome'] == 'same' and result['status_code'] == 200
    assert client.get(f'{workspace_url()}/flows/{result["flow_id"]}').json()['source'] == 'replay'

    [event] = client.get(f'{url}/history').json()

    assert event['field'] == 'retest' and 'Still there' in event['after']
    assert client.get(url).json()['status'] == 'new'


def test_the_proof_is_gone(client: TestClient, workspace: dict, lab_server: str) -> None:
    url = finding(client, {'method': 'GET', 'url': f'{lab_server}/?q=safe', 'status_code': 200, 'reflection': '<b>phantom</b>'})

    assert client.post(f'{url}/retest').json()['outcome'] == 'changed'


def test_scope_and_missing_requests_refuse(client: TestClient, workspace: dict) -> None:
    outside = finding(client, {'method': 'GET', 'url': 'http://example.test/', 'status_code': 200, 'reflection': 'x'})

    assert client.post(f'{outside}/retest').status_code in (403, 422)
    assert client.get(f'{outside}/history').json() == []


def test_a_post_without_its_record_is_not_guessed(client: TestClient, workspace: dict, lab_server: str) -> None:
    url = finding(client, {'method': 'POST', 'url': f'{lab_server}/', 'status_code': 200})

    assert client.post(f'{url}/retest').status_code == 422


def test_proof_in_a_header_comes_back(client: TestClient, workspace: dict, lab_server: str) -> None:
    """
    The header is compared whatever its case, and the request is sent with
    the headers the signature sent.
    """

    with urlopen(f'{lab_server}/') as plain:
        proof = f'CONTENT-TYPE: {plain.headers["Content-Type"]}'

    match = {'method': 'GET', 'url': f'{lab_server}/', 'status_code': 200, 'headers': {'Origin': 'https://evil.example'}, 'reflection': proof}
    result = client.post(f'{finding(client, match)}/retest').json()

    assert result['outcome'] == 'same', result
    assert ['Origin', 'https://evil.example'] in client.get(f'{workspace_url()}/flows/{result["flow_id"]}').json()['request_headers']
