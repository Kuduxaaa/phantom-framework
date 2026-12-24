"""
Cascade tests: deleting a research object deletes its annotation in the
same transaction, on every delete path (history clear, target delete with
its findings, finding delete, workspace delete), and nothing else.
"""

from fastapi.testclient import TestClient

from tests.annotations_support import annotate, count_rows, finding, seed_flows, tag, target, scoped_workspace, workspace_url


def test_clearing_history_deletes_flow_annotations_only(client: TestClient, workspace: dict) -> None:
    """
    `DELETE /flows` removes the annotations of every flow of the workspace,
    and keeps target and finding annotations and the tags.
    """

    base = workspace_url()
    auth = tag(client, 'auth')
    ids = seed_flows(client, [{}, {}])
    host = target(client, '127.0.0.1')

    for flow_id in ids:
        annotate(client, 'flow', flow_id, bookmarked=True, tag_ids=[auth['id']])

    annotate(client, 'target', host['id'], tag_ids=[auth['id']])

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

    scoped_workspace(client)
    base = workspace_url()
    doomed = target(client, 'a.test')
    kept = target(client, 'api.a.test')
    doomed_issue = finding(client, doomed['id'])
    kept_issue = finding(client, kept['id'])

    for kind, object_id in (('target', doomed['id']), ('finding', doomed_issue['id']), ('target', kept['id']), ('finding', kept_issue['id'])):
        annotate(client, kind, object_id, bookmarked=True)

    flow_id = seed_flows(client, [{'host': 'a.test'}])[0]
    annotate(client, 'flow', flow_id, bookmarked=True)

    assert client.delete(f'{base}/targets/{doomed["id"]}').status_code == 204

    remaining = client.get(f'{base}/annotations').json()

    assert sorted((item['object_kind'], item['object_id']) for item in remaining) == sorted([
        ('flow', flow_id), ('target', kept['id']), ('finding', kept_issue['id']),
    ])


def test_deleting_a_finding_deletes_its_annotation(client: TestClient, workspace: dict) -> None:
    """
    A finding delete removes only that finding's annotation.
    """

    base = workspace_url()
    host = target(client, '127.0.0.1')
    doomed = finding(client, host['id'], 'First')
    kept = finding(client, host['id'], 'Second')

    annotate(client, 'finding', doomed['id'], bookmarked=True)
    annotate(client, 'finding', kept['id'], bookmarked=True)

    assert client.delete(f'{base}/findings/{doomed["id"]}').status_code == 204

    remaining = client.get(f'{base}/annotations').json()

    assert [item['object_id'] for item in remaining] == [kept['id']]


def test_annotation_without_object_cannot_survive_a_reused_id(client: TestClient, workspace: dict) -> None:
    """
    After a clear, new flows never inherit the old flows' annotations,
    whatever ids they get.
    """

    base = workspace_url()
    old = seed_flows(client, [{}])[0]

    annotate(client, 'flow', old, bookmarked=True)
    client.delete(f'{base}/flows')

    fresh = seed_flows(client, [{}, {}])

    assert all(row['bookmarked'] is False for row in client.get(f'{base}/flows').json())
    assert len(fresh) == 2 and count_rows(client, 'annotations') == 0
