"""
Addresses of a new target: IPv6 is accepted where the scope covers it,
and a port that cannot exist is refused.
"""

import pytest

from fastapi.testclient import TestClient


API = '/api/v1'


@pytest.mark.parametrize('identifier, status', [
    ('2001:db8::5', 201),
    ('[2001:db8::6]:8443', 201),
    ('2001:db9::5', 422),
    ('10.0.0.1:99999', 422),
    ('10.0.0.1:8080', 201),
])
def test_target_addresses(client: TestClient, identifier: str, status: int) -> None:
    """
    Each address is accepted or refused as written.
    """

    client.patch(f'{API}/workspace', json={'name': 'Six', 'target_domain': '10.0.0.1', 'scope_enabled': True, 'scope_rules': {'in': ['2001:db8::/32', '10.0.0.0/8'], 'out': []}})
    response = client.post(f'{API}/targets', json={'identifier': identifier})

    assert response.status_code == status, response.text
