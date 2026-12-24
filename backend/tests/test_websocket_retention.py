"""
WebSocket frames in retention and deletion: frame payload bytes count
towards stored bytes, prunes remove a session's frames with its flow,
annotated sessions are kept, and clearing history or deleting the vault
removes every frame.
"""

from fastapi.testclient import TestClient

from tests.annotations_support import annotate
from tests.capture_support import prune
from tests.websocket_support import API, count_frames, count_sessions, seed_session


def messages(size: int, count: int = 3) -> list:
    """
    `count` server text messages of `size` bytes each.
    """

    return [{'direction': 'server', 'opcode': 1, 'payload': b'p' * size} for _ in range(count)]


def test_stats_count_frame_payload_bytes(client: TestClient, vault: dict) -> None:
    """
    Statistics report frame bytes and sessions, and include the frames in
    the stored bytes a byte limit applies to.
    """

    seed_session(client, vault['id'], messages(1000))

    stats = client.get(f'{API}/vaults/{vault["id"]}/flows/stats').json()

    assert stats['frame_bytes'] == 3000 and stats['websocket_sessions'] == 1
    assert stats['body_bytes'] == stats['request_body_bytes'] + stats['response_body_bytes'] + 3000


def test_byte_limit_prunes_the_oldest_session_and_its_frames(client: TestClient, vault: dict) -> None:
    """
    A byte limit frees frame payload bytes: the oldest session goes with
    every frame, and the prune reports its bytes.
    """

    old = seed_session(client, vault['id'], messages(1000), age_days=2)
    new = seed_session(client, vault['id'], messages(1000))

    preview = prune(client, vault['id'], dry_run=True, limits={'max_body_bytes': 4000})

    assert preview['deleted'] == 1 and preview['bytes'] == 3000 and count_frames(client, old) == 3

    result = prune(client, vault['id'], limits={'max_body_bytes': 4000})

    assert result['deleted'] == 1 and result['bytes'] == 3000 and result['remaining_bytes'] == 3000
    assert count_frames(client, old) == 0 and count_frames(client, new) == 3 and count_sessions(client) == 1


def test_annotated_sessions_are_kept_unless_included(client: TestClient, vault: dict) -> None:
    """
    An annotated session survives an age prune with its frames; including
    annotated flows removes the session, its frames and its annotation.
    """

    flow_id = seed_session(client, vault['id'], messages(10), age_days=40)
    annotate(client, vault['id'], 'flow', flow_id, bookmarked=True)

    kept = prune(client, vault['id'], limits={'max_age_days': 30})

    assert kept['deleted'] == 0 and kept['annotated_kept'] == 1 and count_frames(client, flow_id) == 3

    gone = prune(client, vault['id'], limits={'max_age_days': 30, 'include_annotated': True})

    assert gone['deleted'] == 1 and count_frames(client) == 0 and count_sessions(client) == 0
    assert client.get(f'{API}/vaults/{vault["id"]}/annotations', params={'kind': 'flow'}).json() == []


def test_clearing_history_and_deleting_the_vault_remove_frames(client: TestClient, vault: dict) -> None:
    """
    Frames go with their flows: on clearing a vault's history and on
    deleting a vault, and only that vault's.
    """

    other = client.post(f'{API}/vaults', json={'name': 'Other', 'target_domain': 'other.test'}).json()

    seed_session(client, vault['id'], messages(10))
    kept = seed_session(client, other['id'], messages(10))

    assert client.delete(f'{API}/vaults/{vault["id"]}/flows').json() == {'deleted': 1, 'kept': 0}
    assert count_frames(client) == 3 and count_frames(client, kept) == 3

    assert client.delete(f'{API}/vaults/{other["id"]}').status_code in (200, 204)
    assert count_frames(client) == 0 and count_sessions(client) == 0
