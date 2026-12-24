"""
Evidence provenance: a recorded finding and a linked request keep the
application version, a linked request keeps the SHA-256 of the exchange
as linked and reports whether the stored request still matches it, and
the digest changes with any part of the exchange.
"""

from fastapi.testclient import TestClient

from app.config import settings
from app.core.evidence.digest import exchange_sha256
from app.models import ProxyFlow
from tests.annotations_support import seed_flows, target, workspace_url


def test_digest_covers_every_part() -> None:
    base = ('GET', 'https://a.test/x', 200, [['a', '1']], b'req', [['b', '2']], b'resp')
    first = exchange_sha256(*base)

    assert first == exchange_sha256(*base) and len(first) == 64

    for index, changed in enumerate(('POST', 'https://a.test/y', 500, [['a', '2']], b'other', [['b', '3']], b'changed')):
        variant = list(base)
        variant[index] = changed

        assert exchange_sha256(*variant) != first

    assert exchange_sha256('GET', 'u', None, [], b'ab', [], b'') != exchange_sha256('GET', 'u', None, [], b'a', [], b'b')


def test_links_keep_version_and_digest(client: TestClient, workspace: dict) -> None:
    host = target(client, '127.0.0.1')
    finding = client.post(f'{workspace_url()}/findings', json={'target_id': host['id'], 'title': 'IDOR'}).json()
    [flow_id] = seed_flows(client, [{'path': '/orders/2', 'response_body': b'{"owner": "someone else"}'}])

    assert finding['app_version'] == settings.VERSION

    [row] = client.post(f'{workspace_url()}/findings/{finding["id"]}/requests', json={'flow_id': flow_id}).json()

    assert (row['app_version'], row['intact'], len(row['sha256'])) == (settings.VERSION, True, 64)

    async def tamper() -> None:
        async with client.app.state.container.session_factory() as session:
            flow = await session.get(ProxyFlow, flow_id)
            flow.response_body = b'{"owner": "me"}'
            await session.commit()

    client.portal.call(tamper)

    assert client.get(f'{workspace_url()}/findings/{finding["id"]}/requests').json()[0]['intact'] is False
