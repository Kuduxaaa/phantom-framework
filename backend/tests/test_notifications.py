"""
Notifications: a repeat within the hour folds into one notification
with a count, read ones are not folded into, marking read works, a
finished scan notifies about new findings and about a resolved finding
observed again, quiet hours hold notifications until they end, and
agents cannot read notifications.
"""

from datetime import datetime, timedelta, timezone

from fastapi.testclient import TestClient

from app.core.notifications.quiet import held_until
from app.models import Scan, ScanStatus, ScanType
from app.services.notifications import notify
from app.services.scan_notices import notice_scan
from tests.agent_support import issue_token
from tests.annotations_support import target, workspace_url


def raise_notice(client: TestClient, key: str) -> int:
    container = client.app.state.container

    async def run() -> int:
        async with container.session_factory() as session:
            return await notify(session, container.bus, 'new_assets', 'Assets', None, '/assets', key)

    return client.portal.call(run)


def test_repeats_fold_and_marking_read(client: TestClient, workspace: dict) -> None:
    first = raise_notice(client, 'k1')

    assert raise_notice(client, 'k1') == first

    rows = client.get('/api/v1/notifications').json()

    assert (rows[0]['id'], rows[0]['count']) == (first, 2)
    assert client.get('/api/v1/notifications/unread-count').json()['unread'] == 1
    assert client.post('/api/v1/notifications/read', json={}).json()['marked'] == 1
    assert raise_notice(client, 'k1') != first
    assert len(client.get('/api/v1/notifications?unread=true').json()) == 1


def test_scan_notices_new_findings_and_regressions(client: TestClient, workspace: dict) -> None:
    host = target(client, '127.0.0.1')
    finding = client.post(f'{workspace_url()}/findings', json={'title': 'Reflected XSS', 'severity': 'high', 'target_id': host['id'], 'affected_url': 'http://127.0.0.1/q'}).json()

    client.patch(f'{workspace_url()}/findings/{finding["id"]}', json={'status': 'resolved'})

    container = client.app.state.container

    async def run() -> None:
        async with container.session_factory() as session:
            scan = Scan(target_id=host['id'], scan_type=ScanType.VULNERABILITY_SCAN, status=ScanStatus.COMPLETED, config={})
            session.add(scan)
            await session.commit()
            await notice_scan(session, container.bus, scan, '127.0.0.1', [{'signature_pk': None, 'title': 'Reflected XSS', 'severity': 'high', 'url': 'http://127.0.0.1/q'}], 2)

            other = Scan(target_id=host['id'], scan_type=ScanType.VULNERABILITY_SCAN, status=ScanStatus.COMPLETED, config={})
            session.add(other)
            await session.commit()
            await notice_scan(session, container.bus, other, '127.0.0.1', [], 1)

    client.portal.call(run)

    rows = client.get('/api/v1/notifications').json()
    kinds = {row['kind']: row for row in rows}

    assert [(row['title'], row['count']) for row in rows if row['kind'] == 'new_findings'] == [('1 new finding on 127.0.0.1', 1), ('2 new findings on 127.0.0.1', 1)]
    assert kinds['regression']['link'] == f'/findings?finding={finding["id"]}'
    assert client.get(f'{workspace_url()}/findings/{finding["id"]}').json()['status'] == 'resolved'


def test_agents_cannot_read_notifications(client: TestClient) -> None:
    token, _ = issue_token(client, preset='full_access')

    assert client.get('/api/v1/notifications', headers={'Authorization': f'Bearer {token}'}).status_code in (401, 403)


def test_quiet_hours_hold_notifications(client: TestClient, workspace: dict) -> None:
    later = (datetime.now(timezone.utc) + timedelta(hours=2)).isoformat()
    before = raise_notice(client, 'held')

    assert client.put('/api/v1/notifications/quiet', json={'until': later}).status_code == 200

    assert raise_notice(client, 'held') == raise_notice(client, 'held') != before
    assert [(row['id'], row['count']) for row in client.get('/api/v1/notifications').json()] == [(before, 1)]
    assert client.get('/api/v1/notifications/unread-count').json()['unread'] == 1

    client.post('/api/v1/notifications/read', json={})
    client.put('/api/v1/notifications/quiet', json={})

    assert client.get('/api/v1/notifications/unread-count').json()['unread'] == 1

    raise_notice(client, 'shown')

    assert len(client.get('/api/v1/notifications').json()) == 3


def test_daily_window_runs_past_midnight() -> None:
    daily = {'start': '22:00', 'end': '06:00', 'tz': 'Asia/Tbilisi'}

    inside = datetime(2026, 12, 1, 20, 30, tzinfo=timezone.utc)
    outside = datetime(2026, 12, 1, 12, 0, tzinfo=timezone.utc)

    assert held_until({'daily': daily}, inside) == datetime(2026, 12, 2, 2, 0, tzinfo=timezone.utc)
    assert held_until({'daily': daily}, outside) is None
    assert held_until({'until': '2026-12-01T13:00:00Z', 'daily': daily}, outside) == datetime(2026, 12, 1, 13, 0, tzinfo=timezone.utc)
