"""
The tamper-evident audit trail: sealing, verification that finds a
changed, removed or back-dated row, retention that removes whole sealed
blocks and still verifies, the JSON lines export, and user-only access.
"""

import json

from datetime import datetime, timedelta, timezone
from typing import List

from fastapi.testclient import TestClient
from sqlalchemy import text

from app.core.audit_chain import row_digest
from app.models import AgentAudit
from app.repositories.agent_audit import AgentAuditRepository
from tests.agent_support import bearer, issue_token
from tests.notes_support import run_sql


API = '/api/v1/connections/activity'


def write(client: TestClient, count: int, operation: str = 'note_get', days_ago: int = 0) -> List[int]:
    """
    Audit rows as the services write them.
    """

    async def add() -> List[int]:
        async with client.app.state.container.session_factory() as session:
            rows = [AgentAudit(actor='agent', operation=f'{operation}', resource='notes', action='read', outcome='ok', transport='mcp') for _ in range(count)]

            for row in rows:
                session.add(row)

            await session.commit()

            if days_ago:
                await session.execute(text('UPDATE agent_audit SET created_at = :at WHERE id IN (' + ','.join(str(row.id) for row in rows) + ')'), {'at': datetime.now(timezone.utc) - timedelta(days=days_ago)})
                await session.commit()

            return [row.id for row in rows]

    return client.portal.call(add)


def integrity(client: TestClient) -> dict:
    response = client.get(f'{API}/integrity')

    assert response.status_code == 200, response.text

    return response.json()


def test_sealed_rows_verify_and_new_rows_wait_for_the_next_seal(client: TestClient) -> None:
    write(client, 5)
    sealed = client.post(f'{API}/seal').json()

    assert sealed['ok'] and sealed['sealed_rows'] >= 5 and sealed['unsealed_rows'] == 0 and len(sealed['head_hash']) == 64

    write(client, 2)
    later = integrity(client)

    assert later['ok'] and later['unsealed_rows'] == 2 and later['head_hash'] == sealed['head_hash']


def test_a_changed_row_is_found(client: TestClient) -> None:
    ids = write(client, 4)
    client.post(f'{API}/seal')

    run_sql(client, 'UPDATE agent_audit SET outcome = :outcome WHERE id = :id', outcome='denied', id=ids[1])
    report = integrity(client)

    assert report['ok'] is False and report['broken']['reason'] == 'a sealed row was changed'
    assert report['broken']['from_id'] < ids[1] <= report['broken']['to_id']


def test_a_removed_row_is_found(client: TestClient) -> None:
    ids = write(client, 4)
    client.post(f'{API}/seal')

    run_sql(client, 'DELETE FROM agent_audit WHERE id = :id', id=ids[2])

    assert 'rows were sealed' in integrity(client)['broken']['reason']


def test_a_rewritten_seal_is_found(client: TestClient) -> None:
    write(client, 3)
    client.post(f'{API}/seal')
    write(client, 3)
    client.post(f'{API}/seal')

    run_sql(client, "UPDATE audit_seals SET hash = :hash WHERE id = (SELECT MIN(id) FROM audit_seals)", hash='f' * 64)

    assert integrity(client)['ok'] is False


def test_retention_removes_whole_blocks_and_what_remains_verifies(client: TestClient) -> None:
    old = write(client, 6, days_ago=200)
    client.post(f'{API}/seal')
    recent = write(client, 4)
    client.post(f'{API}/seal')

    async def prune() -> int:
        async with client.app.state.container.session_factory() as session:
            deleted = await AgentAuditRepository(session).prune(1_000, datetime.now(timezone.utc) - timedelta(days=90))
            await session.commit()

            return deleted

    deleted = client.portal.call(prune)
    left = [row[0] for row in run_sql(client, 'SELECT id FROM agent_audit ORDER BY id')]
    report = integrity(client)

    assert deleted >= len(old) and not set(old) & set(left) and set(recent) <= set(left)
    assert report['ok'] and report['seals'] >= 1 and report['anchor'] != '0' * 64


def test_the_export_carries_seals_and_row_digests(client: TestClient) -> None:
    ids = write(client, 3)
    response = client.get(f'{API}/export')
    lines = [json.loads(line) for line in response.text.splitlines()]
    rows = {line['id']: line for line in lines if line['kind'] == 'row'}

    async def stored() -> List[AgentAudit]:
        async with client.app.state.container.session_factory() as session:
            return [await session.get(AgentAudit, row_id) for row_id in ids]

    assert response.status_code == 200 and response.headers['content-type'].startswith('application/x-ndjson')
    assert any(line['kind'] == 'seal' for line in lines)
    assert all(rows[row.id]['digest'] == row_digest(row) for row in client.portal.call(stored))


def test_agents_cannot_read_or_seal_the_trail(client: TestClient) -> None:
    token, _ = issue_token(client, preset='full_access')

    assert client.get(f'{API}/integrity', headers=bearer(token)).status_code == 403
    assert client.post(f'{API}/seal', headers=bearer(token)).status_code == 403
    assert client.get(f'{API}/export', headers=bearer(token)).status_code == 403
