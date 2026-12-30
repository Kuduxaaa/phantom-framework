"""
Annotated flows and pruning, and the storage statistics of a workspace.
"""

from fastapi.testclient import TestClient

from app.models import FlowSource
from tests.annotations_support import annotate, count_rows, seed_flows, tag, scoped_workspace, workspace_url
from tests.capture_support import days_ago, prune, stored_flows
from tests.reports_support import finding, target


def annotated_workspace(client: TestClient) -> list:
    """
    A workspace with six flows, the three oldest bookmarked, noted and tagged.

    Returns:
        Flow ids.
    """

    scoped_workspace(client)
    ids = seed_flows(client, [{'response_body': b'x' * 10} for _ in range(6)])
    label = tag(client, 'keep')

    annotate(client, 'flow', ids[0], bookmarked=True)
    annotate(client, 'flow', ids[1], note='login bypass')
    annotate(client, 'flow', ids[2], tag_ids=[label['id']])

    return ids


def test_annotated_flows_are_kept_by_default(client: TestClient) -> None:
    """
    Bookmarked, noted and tagged flows count towards the limits but are
    never deleted unless included.
    """

    ids = annotated_workspace(client)

    result = prune(client, limits={'max_flows': 1})

    assert result['deleted'] == 3 and result['annotated_kept'] == 3 and result['remaining_flows'] == 3
    assert [flow.id for flow in stored_flows(client)] == ids[:3]
    assert count_rows(client, 'annotations') == 3


def test_included_annotated_flows_go_with_their_annotations(client: TestClient) -> None:
    """
    With include_annotated, annotated flows are pruned like any other and
    their annotations and tag links are deleted in the same transaction;
    the tag itself stays.
    """

    ids = annotated_workspace(client)

    preview = prune(client, dry_run=True, limits={'max_flows': 2, 'include_annotated': True})

    assert preview['deleted'] == 4 and preview['annotated_kept'] == 0
    assert count_rows(client, 'annotations') == 3

    prune(client, limits={'max_flows': 2, 'include_annotated': True})

    assert [flow.id for flow in stored_flows(client)] == ids[4:]
    assert count_rows(client, 'annotations') == 0 and count_rows(client, 'annotation_tags') == 0
    assert count_rows(client, 'tags') == 1


def test_stats_describe_the_stored_history(client: TestClient) -> None:
    """
    Flow count, body bytes per side, time range, sources and annotated
    flows.
    """

    scoped_workspace(client)

    seed_flows(client, [
        {'source': FlowSource.PROXY, 'request_body': b'q' * 5, 'response_body': b'r' * 20, 'created_at': days_ago(3)},
        {'source': FlowSource.REPLAY, 'response_body': b'r' * 7, 'created_at': days_ago(2)},
        {'source': FlowSource.IMPORT, 'created_at': days_ago(1)},
    ])

    flow_id = stored_flows(client)[0].id
    annotate(client, 'flow', flow_id, bookmarked=True)

    stats = client.get(f'{workspace_url()}/flows/stats').json()

    assert stats['flows'] == 3 and stats['annotated'] == 1
    assert stats['request_body_bytes'] == 5 and stats['response_body_bytes'] == 27 and stats['body_bytes'] == 32
    assert stats['by_source'] == {'proxy': 1, 'replay': 1, 'import': 1}
    assert stats['oldest_at'] < stats['newest_at']
    assert stats['skipped_by_filter'] == 0 and stats['skipped_by_reason'] == {}


def test_evidence_of_a_finding_is_never_pruned(client: TestClient) -> None:
    """
    A flow linked to a finding outlives every limit, also when annotated
    flows may go.
    """

    ids = annotated_workspace(client)
    host = target(client, 'app.a.test')
    proven = finding(client, host['id'], title='IDOR')

    assert client.post(f'{workspace_url()}/findings/{proven["id"]}/requests', json={'flow_id': ids[1]}).status_code in (200, 201)

    prune(client, limits={'max_flows': 1, 'include_annotated': True})

    assert ids[1] in [flow.id for flow in stored_flows(client)]
    assert len(client.get(f'{workspace_url()}/findings/{proven["id"]}/requests').json()) == 1
