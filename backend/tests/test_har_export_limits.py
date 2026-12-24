"""
HAR export limits: the entry limit is enforced before streaming, and a
large export is read from the database page by page.
"""

from typing import List

import pytest

from fastapi.testclient import TestClient

from app.core.har.limits import EXPORT_PAGE
from app.repositories import ProxyFlowRepository
from app.services.har import export_service
from tests.annotations_support import seed_flows
from tests.har_support import export, exported


def test_entry_limit(client: TestClient, workspace: dict, monkeypatch: pytest.MonkeyPatch) -> None:
    """
    An export over the entry limit is refused before streaming, with a
    message that suggests narrowing it.
    """

    monkeypatch.setattr(export_service, 'MAX_EXPORT_ENTRIES', 2)
    seed_flows(client, [{}, {}, {}])

    refused = export(client)

    assert refused.status_code == 422 and 'filters' in refused.json()['error']['message']
    assert refused.json()['error']['details'] == {'limit': 2, 'matching': 3}
    assert export(client, method='GET', ids=[1, 2]).status_code == 200


def test_large_export_is_read_page_by_page(client: TestClient, workspace: dict, monkeypatch: pytest.MonkeyPatch) -> None:
    """
    5,000 flows are exported completely while the database is read in
    pages of at most EXPORT_PAGE flows.
    """

    seed_flows(client, [{'path': f'/item/{index}'} for index in range(5000)])

    limits: List[int] = []
    original = ProxyFlowRepository.page_all

    async def recording(self, criteria):
        """
        Record each page size before reading the page.
        """

        limits.append(criteria.limit)

        return await original(self, criteria)

    monkeypatch.setattr(ProxyFlowRepository, 'page_all', recording)

    response, document = exported(client)
    paths = [item['request']['url'] for item in document['log']['entries']]

    assert len(paths) == 5000 and paths[0].endswith('/item/0') and paths[-1].endswith('/item/4999')
    assert max(limits) <= EXPORT_PAGE and len(limits) >= 5000 // EXPORT_PAGE
    assert response.headers['x-phantom-entries'] == '5000'
