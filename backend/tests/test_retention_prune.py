"""
On-demand pruning: limits by count, body bytes and age, their order,
dry runs, the saved policy, workspace isolation and the `proxy.pruned` event.
"""

from fastapi.testclient import TestClient

from tests.annotations_support import seed_flows, scoped_workspace, workspace_url
from tests.capture_support import API, days_ago, prune, stored_flows
from tests.payloads_support import events


def body(size: int) -> dict:
    """
    Column overrides for a flow with a response body of `size` bytes.
    """

    return {'response_body': b'r' * size, 'response_size': size}


def test_count_limit_deletes_the_oldest_flows(client: TestClient) -> None:
    """
    `max_flows` keeps the newest flows of the workspace.
    """

    scoped_workspace(client)
    ids = seed_flows(client, [{'path': f'/{index}'} for index in range(10)])

    result = prune(client, limits={'max_flows': 4})

    assert result['deleted'] == 6 and result['by_reason'] == {'age': 0, 'count': 6, 'bytes': 0}
    assert result['remaining_flows'] == 4 and result['dry_run'] is False
    assert [flow.id for flow in stored_flows(client)] == ids[6:]


def test_bytes_limit_frees_the_oldest_bodies(client: TestClient) -> None:
    """
    `max_body_bytes` deletes the oldest flows until the stored request
    and response bodies fit.
    """

    scoped_workspace(client)
    ids = seed_flows(client, [{**body(100), 'request_body': b'q' * 10} for _ in range(10)])

    result = prune(client, limits={'max_body_bytes': 350})

    assert result['deleted'] == 7 and result['bytes'] == 770
    assert result['remaining_bytes'] == 330 and result['by_reason']['bytes'] == 7
    assert [flow.id for flow in stored_flows(client)] == ids[7:]


def test_age_limit_uses_the_recording_time(client: TestClient) -> None:
    """
    `max_age_days` deletes flows recorded before the cutoff, whatever
    their position.
    """

    scoped_workspace(client)
    ids = seed_flows(client, [
        {'created_at': days_ago(40)},
        {'created_at': days_ago(1)},
        {'created_at': days_ago(31)},
        {'created_at': days_ago(29)},
    ])

    result = prune(client, limits={'max_age_days': 30})

    assert result['deleted'] == 2 and result['by_reason'] == {'age': 2, 'count': 0, 'bytes': 0}
    assert [flow.id for flow in stored_flows(client)] == [ids[1], ids[3]]


def test_limits_apply_in_order_and_dry_run_matches_the_real_run(client: TestClient) -> None:
    """
    Age, then count, then bytes, each on what the previous left; a dry
    run reports exactly what the real run then deletes, and deletes
    nothing itself.
    """

    scoped_workspace(client)
    ids = seed_flows(client, [
        {**body(10), 'created_at': days_ago(50)},
        *[{**body(10), 'created_at': days_ago(2)} for _ in range(5)],
        {**body(500), 'created_at': days_ago(1)},
        {**body(10), 'created_at': days_ago(1)},
    ])

    limits = {'max_age_days': 7, 'max_flows': 5, 'max_body_bytes': 515}

    preview = prune(client, dry_run=True, limits=limits)

    assert len(stored_flows(client)) == 8

    result = prune(client, limits=limits)

    assert {**preview, 'dry_run': False} == result
    assert result['by_reason'] == {'age': 1, 'count': 2, 'bytes': 3}
    assert [flow.id for flow in stored_flows(client)] == ids[6:]


def test_saved_policy_applies_when_limits_are_omitted(client: TestClient) -> None:
    """
    Without `limits` the saved policy's limits apply, enabled or not;
    without any limit nothing is deleted.
    """

    scoped_workspace(client)
    seed_flows(client, [{} for _ in range(5)])

    assert prune(client)['deleted'] == 0

    response = client.put(f'{API}/proxy/retention', json={'max_flows': 2})

    assert response.status_code == 200 and response.json()['policy']['enabled'] is False

    assert client.post(f'{workspace_url()}/flows/prune').json()['deleted'] == 3
    assert len(stored_flows(client)) == 2


def test_prune_is_announced(client: TestClient) -> None:
    """
    A real prune that deleted something is announced once, a dry run never.
    """

    scoped_workspace(client)
    seed_flows(client, [body(7) for _ in range(4)])

    subscription = client.app.state.container.bus.subscribe()

    prune(client, dry_run=True, limits={'max_flows': 1})
    prune(client, limits={'max_flows': 1})
    prune(client, limits={'max_flows': 1})

    announced = [event for event in events(client, subscription) if event['type'] == 'proxy.pruned']
    subscription.close()

    assert len(stored_flows(client)) == 1
    assert len(announced) == 1
    assert announced[0]['data'] == {'deleted': 3, 'bytes': 21}


def test_prune_validation(client: TestClient) -> None:
    """
    Limits are bounded.
    """

    scoped_workspace(client)

    assert client.post(f'{workspace_url()}/flows/prune', json={'limits': {'max_flows': 0}}).status_code == 422
    assert client.post(f'{workspace_url()}/flows/prune', json={'limits': {'max_age_days': -1}}).status_code == 422
