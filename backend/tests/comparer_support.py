"""
Helpers shared by the comparison tests: captured flows and comparison
calls over the REST API.
"""

from typing import Any, Dict, List

from fastapi.testclient import TestClient

from tests.annotations_support import seed_flows, workspace_url


def comparisons_url() -> str:
    """
    The comparison routes of a workspace.
    """

    return f'{workspace_url()}/comparisons'


def two_flows(client: TestClient, host: str = 'app.test') -> List[int]:
    """
    Two captured exchanges of one endpoint that differ in method and
    status.
    """

    return seed_flows(client, [
        {'host': host, 'path': '/account', 'status_code': 200, 'response_size': 120},
        {'host': host, 'path': '/account', 'status_code': 403, 'method': 'POST', 'request_size': 18},
    ])


def call(client: TestClient, method: str, url: str, expect: int = 200, **json: Any) -> Any:
    """
    Send a request that must answer `expect`; the JSON body, or None.
    """

    response = client.request(method, url, json=json if json else None)

    assert response.status_code == expect, response.text

    return response.json() if response.content else None


def save(client: TestClient, expect: int = 201, **fields: Any) -> Dict[str, Any]:
    """
    Save a named comparison.
    """

    return call(client, 'POST', comparisons_url(), expect, **fields)
