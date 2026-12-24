"""
Scan retention: kept forever by default; with a number of days, finished
scans older than that are deleted except the newest of each target, live
scans are never touched, findings stay (detached), and agents cannot
change the policy.
"""

from datetime import datetime, timedelta, timezone

from fastapi.testclient import TestClient

from app.models import Scan, ScanStatus, ScanType
from app.services.scan_retention import prune
from tests.agent_support import issue_token
from tests.annotations_support import target, workspace_url


def store(client: TestClient, target_id: int, status: ScanStatus, days_ago: int) -> int:
    container = client.app.state.container

    async def run() -> int:
        async with container.session_factory() as session:
            ended = datetime.now(timezone.utc) - timedelta(days=days_ago)
            scan = Scan(target_id=target_id, scan_type=ScanType.VULNERABILITY_SCAN, status=status, config={}, completed_at=ended)
            session.add(scan)
            await session.commit()

            return scan.id

    return client.portal.call(run)


def test_retention_keeps_recent_live_and_latest(client: TestClient, workspace: dict) -> None:
    host = target(client, '127.0.0.1')
    old = [store(client, host['id'], ScanStatus.COMPLETED, days) for days in (90, 80, 70)]
    recent = store(client, host['id'], ScanStatus.COMPLETED, 1)
    live = store(client, host['id'], ScanStatus.RUNNING, 120)
    finding = client.post(f'{workspace_url()}/findings', json={'title': 'Kept', 'severity': 'low', 'target_id': host['id']}).json()
    container = client.app.state.container

    assert client.get('/api/v1/scan-retention').json() == {'days': None, 'keep_latest': 3}
    assert client.portal.call(lambda: prune(container.session_factory, container.bus)) == 0

    saved = client.put('/api/v1/scan-retention', json={'days': 30, 'keep_latest': 1})

    assert saved.status_code == 200, saved.text

    remaining = {row['id'] for row in client.get(f'{workspace_url()}/scans').json()}

    assert remaining >= {recent, live}
    assert not remaining & set(old)
    assert client.get(f'{workspace_url()}/findings/{finding["id"]}').status_code == 200


def test_agents_cannot_change_retention(client: TestClient) -> None:
    token, _ = issue_token(client, preset='full_access')

    assert client.put('/api/v1/scan-retention', json={'days': 1}, headers={'Authorization': f'Bearer {token}'}).status_code in (401, 403)
