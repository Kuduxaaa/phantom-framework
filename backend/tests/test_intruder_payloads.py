"""
Payload collections read by a running attack: small collections are read
once, large ones through a moving window with wrap-around and one seek,
and a collection that shrank yields a per-request error.
"""

import pytest

from fastapi.testclient import TestClient

from app.runtime.intruder import payloads
from app.runtime.intruder.payloads import CollectionReader, PayloadMissing
from tests.payloads_support import append, create as create_collection


def read(client: TestClient, collection_id: int, indexes: list) -> list:
    """
    Values at indexes, read in order by one reader.
    """

    async def run() -> list:
        """
        Read on the application's loop.
        """

        reader = CollectionReader(client.app.state.container.session_factory, collection_id)
        found = []

        for index in indexes:
            try:
                found.append((await reader.value(index))[0])

            except PayloadMissing:
                found.append(None)

        return found

    return client.portal.call(run)


@pytest.mark.parametrize('cached', [True, False])
def test_reader_serves_every_access_pattern(client: TestClient, workspace: dict, monkeypatch: pytest.MonkeyPatch, cached: bool) -> None:
    """
    Sequential reads, wrap-around to the start (the inner set of a
    cluster bomb), a jump (a resumed attack) and a missing index give the
    same answers with the whole collection in memory or read 3 at a time.
    """

    if not cached:
        monkeypatch.setattr(payloads, 'COLLECTION_CACHE_ITEMS', 2)
        monkeypatch.setattr(payloads, 'COLLECTION_PAGE', 3)

    collection = create_collection(client, 'Ten')
    append(client, collection, [f'v{index}' for index in range(10)])

    order = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 0, 1, 2, 7, 8, 10]
    expected = [f'v{index}' for index in order[:-1]] + [None]

    assert read(client, collection['id'], order) == expected
