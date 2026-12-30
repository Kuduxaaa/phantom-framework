"""
Duplicate findings: candidates are grouped by a deterministic key (same
target, weakness when both carry a CWE else title or signature, URL
ignoring query values and a trailing slash, parameter), nothing is merged
until a person merges, a merge keeps chains one level deep, and a split
restores the status before the merge. Agents see candidates only.
"""

from fastapi.testclient import TestClient

from app.core.findings.dedupe import duplicate_key, normal_url
from tests.annotations_support import target, workspace_url
from tests.test_mcp import tool


def record(client: TestClient, target_id: int, **fields) -> dict:
    response = client.post(f'{workspace_url()}/findings', json={'target_id': target_id, 'title': 'Reflected XSS', **fields})

    assert response.status_code == 201, response.text

    return response.json()


def test_urls_and_keys_ignore_what_does_not_change_the_place() -> None:
    assert normal_url('HTTPS://Shop.Example:443/search/?q=1&b=2#top') == 'https://shop.example/search?b&q'
    assert normal_url('http://shop.example:8080/') == 'http://shop.example:8080/'
    assert duplicate_key(1, None, ' Reflected  XSS', 'https://a.test/x?q=1', 'Q') == duplicate_key(1, None, 'reflected xss', 'https://A.test/x/?q=2', 'q')
    assert duplicate_key(1, 4, 'A', 'https://a.test/x', None) != duplicate_key(1, None, 'A', 'https://a.test/x', None)
    assert duplicate_key(1, 4, 'Local file read', 'https://a.test/x', 'file', 'CWE-22') == duplicate_key(1, None, 'Path traversal in file', 'https://a.test/x', 'file', 'cwe-22')
    assert duplicate_key(1, 4, 'A', 'https://a.test/x', 'id', 'CWE-89') == duplicate_key(1, None, 'B', 'https://a.test/x?ID=1', 'id', 'CWE-89')
    assert duplicate_key(1, 4, 'A', 'https://a.test/x', 'id', 'CWE-89') != duplicate_key(1, None, 'B', 'https://a.test/x?page=1', 'id', 'CWE-89')


def test_an_agent_is_told_what_looks_the_same(client: TestClient, workspace: dict) -> None:
    host = target(client, '127.0.0.1')
    first = record(client, host['id'], affected_url='http://127.0.0.1/product', affected_parameter='id', cwe_id='CWE-89')
    fields = {'target_id': host['id'], 'severity': 'high', 'cwe_id': 'CWE-89', 'affected_parameter': 'id'}

    assert tool(client, 'finding_create', title='SQL injection', affected_url='http://127.0.0.1/product?id=1', **fields)['possible_duplicates'] == [first['id']]
    assert 'possible_duplicates' not in tool(client, 'finding_create', title='SQL injection', affected_url='http://127.0.0.1/other', **fields)


def test_same_weakness_groups_across_engines(client: TestClient, workspace: dict) -> None:
    host = target(client, '127.0.0.1')
    base = f'{workspace_url()}/findings'

    signature = record(client, host['id'], title='Local file read', affected_url='http://127.0.0.1/manual', affected_parameter='file', cwe_id='CWE-22')
    agent = record(client, host['id'], title='Path traversal in /manual file parameter', affected_url='http://127.0.0.1/manual', affected_parameter='file', cwe_id='CWE-22')

    groups = client.get(f'{base}/duplicates').json()

    assert [(group['primary_id'], [item['id'] for item in group['findings']]) for group in groups] == [(signature['id'], [signature['id'], agent['id']])]
    assert groups[0]['reason'] == 'Same target, weakness and URL and parameter'


def test_candidates_merge_and_split(client: TestClient, workspace: dict) -> None:
    host = target(client, '127.0.0.1')
    base = f'{workspace_url()}/findings'

    first = record(client, host['id'], affected_url='http://127.0.0.1/search?q=a', affected_parameter='q')
    second = record(client, host['id'], title='reflected  xss', affected_url='http://127.0.0.1/search/?q=b', affected_parameter='Q')
    third = record(client, host['id'], affected_url='http://127.0.0.1/search?q=c', affected_parameter='q')
    record(client, host['id'], affected_url='http://127.0.0.1/profile', affected_parameter='q')

    groups = client.get(f'{base}/duplicates').json()

    assert [(group['primary_id'], [item['id'] for item in group['findings']]) for group in groups] == [(first['id'], [first['id'], second['id'], third['id']])]
    assert groups[0]['reason'] == 'Same target, title and URL and parameter'
    assert tool(client, 'finding_duplicates')['groups'][0]['primary_id'] == first['id']
    assert client.get(f'{base}/{second["id"]}').json()['is_duplicate'] is False

    client.patch(f'{base}/{second["id"]}', json={'status': 'triaging'})

    merged = client.post(f'{base}/{second["id"]}/merge', json={'into_id': third['id']}).json()

    assert (merged['status'], merged['is_duplicate'], merged['duplicate_of_id']) == ('duplicate', True, third['id'])
    assert client.post(f'{base}/{first["id"]}/merge', json={'into_id': second['id']}).status_code in (400, 422)

    client.post(f'{base}/{third["id"]}/merge', json={'into_id': first['id']})

    assert client.get(f'{base}/{second["id"]}').json()['duplicate_of_id'] == first['id']
    assert client.get(f'{base}/duplicates').json() == []

    split = client.post(f'{base}/{second["id"]}/split').json()

    assert (split['status'], split['is_duplicate'], split['duplicate_of_id']) == ('triaging', False, None)
    assert [row['after'] for row in client.get(f'{base}/{second["id"]}/history').json() if row['field'] == 'duplicate'] == [f'#{third["id"]}', f'#{first["id"]}', None]
    assert client.post(f'{base}/{second["id"]}/split').status_code in (400, 422)
    assert client.post(f'{base}/{first["id"]}/merge', json={'into_id': first['id']}).status_code in (400, 422)


def test_deleting_the_primary_keeps_the_group(client: TestClient, workspace: dict) -> None:
    """
    The oldest member takes the deleted finding's place with the status
    it had before the merge; the others point at it.
    """

    host = target(client, '127.0.0.1')
    base = f'{workspace_url()}/findings'
    primary, second, third = [record(client, host['id'], affected_url=f'http://127.0.0.1/search?q={mark}', affected_parameter='q')['id'] for mark in 'abc']

    client.patch(f'{base}/{second}', json={'status': 'triaging'})

    for member in (second, third):
        client.post(f'{base}/{member}/merge', json={'into_id': primary})

    assert client.delete(f'{base}/{primary}').status_code == 204

    heir, other = (client.get(f'{base}/{member}').json() for member in (second, third))

    assert (heir['status'], heir['is_duplicate'], heir['duplicate_of_id']) == ('triaging', False, None)
    assert (other['status'], other['is_duplicate'], other['duplicate_of_id']) == ('duplicate', True, second)
