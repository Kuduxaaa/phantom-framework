"""
Cascade tests: deleting a research object deletes its annotation in the
same transaction, on every delete path (history clear, target delete with
its findings, finding delete, vault delete), and nothing else.
"""

from fastapi.testclient import TestClient

from tests.annotations_support import annotate, count_rows, finding, seed_flows, tag, target, two_vaults, vault_url


def test_clearing_history_deletes_flow_annotations_only(client: TestClient, vault: dict) -> None:
    """
    `DELETE /flows` removes the annotations of every flow of the vault,
    and keeps target and finding annotations and the tags.
    """

    base = vault_url(vault['id'])
    auth = tag(client, vault['id'], 'auth')
    ids = seed_flows(client, vault['id'], [{}, {}])
    host = target(client, vault['id'], '127.0.0.1')

    for flow_id in ids:
        annotate(client, vault['id'], 'flow', flow_id, bookmarked=True, tag_ids=[auth['id']])

    annotate(client, vault['id'], 'target', host['id'], tag_ids=[auth['id']])

    assert client.delete(f'{base}/flows').json() == {'deleted': 2, 'kept': 0}

    remaining = client.get(f'{base}/annotations').json()

    assert [(item['object_kind'], item['object_id']) for item in remaining] == [('target', host['id'])]
    assert count_rows(client, 'annotation_tags') == 1
    assert client.get(f'{base}/tags').json()[0]['count'] == 1


def test_deleting_a_target_deletes_its_and_its_findings_annotations(client: TestClient) -> None:
    """
    A target delete removes the target's annotation and those of its
    findings (deleted with it), but not another target's or its findings'.
    """

    vault_id, _other_vault = two_vaults(client)
    base = vault_url(vault_id)
    doomed = target(client, vault_id, 'a.test')
    kept = target(client, vault_id, 'api.a.test')
    doomed_issue = finding(client, vault_id, doomed['id'])
    kept_issue = finding(client, vault_id, kept['id'])

    for kind, object_id in (('target', doomed['id']), ('finding', doomed_issue['id']), ('target', kept['id']), ('finding', kept_issue['id'])):
        annotate(client, vault_id, kind, object_id, bookmarked=True)

    flow_id = seed_flows(client, vault_id, [{'host': 'a.test'}])[0]
    annotate(client, vault_id, 'flow', flow_id, bookmarked=True)

    assert client.delete(f'{base}/targets/{doomed["id"]}').status_code == 204

    remaining = client.get(f'{base}/annotations').json()

    assert sorted((item['object_kind'], item['object_id']) for item in remaining) == sorted([
        ('flow', flow_id), ('target', kept['id']), ('finding', kept_issue['id']),
    ])


def test_deleting_a_finding_deletes_its_annotation(client: TestClient, vault: dict) -> None:
    """
    A finding delete removes only that finding's annotation.
    """

    base = vault_url(vault['id'])
    host = target(client, vault['id'], '127.0.0.1')
    doomed = finding(client, vault['id'], host['id'], 'First')
    kept = finding(client, vault['id'], host['id'], 'Second')

    annotate(client, vault['id'], 'finding', doomed['id'], bookmarked=True)
    annotate(client, vault['id'], 'finding', kept['id'], bookmarked=True)

    assert client.delete(f'{base}/findings/{doomed["id"]}').status_code == 204

    remaining = client.get(f'{base}/annotations').json()

    assert [item['object_id'] for item in remaining] == [kept['id']]


def test_deleting_a_vault_deletes_its_tags_annotations_and_views(client: TestClient) -> None:
    """
    A vault delete removes its tags, annotations, tag links and views, and
    leaves the other vault's untouched.
    """

    first, second = two_vaults(client)

    for vault_id in (first, second):
        label = tag(client, vault_id, 'auth')
        flow_id = seed_flows(client, vault_id, [{'host': 'a.test'}])[0]
        annotate(client, vault_id, 'flow', flow_id, tag_ids=[label['id']], note='n')
        client.post(f'{vault_url(vault_id)}/views', json={'name': 'Mine', 'query': {'v': 1, 'tag_ids': [label['id']]}})

    assert client.delete(f'{vault_url(first)}').status_code == 204

    for table in ('tags', 'annotations', 'annotation_tags', 'saved_views'):
        assert count_rows(client, table) == 1, table

    assert len(client.get(f'{vault_url(second)}/annotations').json()) == 1


def test_annotation_without_object_cannot_survive_a_reused_id(client: TestClient, vault: dict) -> None:
    """
    After a clear, new flows never inherit the old flows' annotations,
    whatever ids they get.
    """

    base = vault_url(vault['id'])
    old = seed_flows(client, vault['id'], [{}])[0]

    annotate(client, vault['id'], 'flow', old, bookmarked=True)
    client.delete(f'{base}/flows')

    fresh = seed_flows(client, vault['id'], [{}, {}])

    assert all(row['bookmarked'] is False for row in client.get(f'{base}/flows').json())
    assert len(fresh) == 2 and count_rows(client, 'annotations') == 0
