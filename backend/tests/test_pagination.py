"""
One way to page: numeric-continuation lists also answer `next_cursor`,
and `cursor` with that token continues them; other lists keep their own
`next_cursor`; foreign or broken tokens are ignored, not trusted.
"""

from fastapi.testclient import TestClient

from app.api.pagination import decode, encode, rewrite_query, with_cursor
from tests.repeater_support import create, raw, tabs_url


def test_tokens_round_trip_and_rewrite_queries() -> None:
    token = encode('before_id', 42)

    assert decode(token) == ('before_id', 42)
    assert decode('pc1.not-base64!') is None and decode('abc') is None
    assert decode(encode('evil', 1)) is None
    assert rewrite_query(f'limit=5&cursor={token}&before_id=9'.encode()) == b'limit=5&before_id=42'
    assert rewrite_query(b'cursor=opaque-native') == b'cursor=opaque-native'


def test_documents_get_a_cursor_only_when_they_continue_by_number() -> None:
    assert with_cursor({'items': [], 'next_before_id': 7})['next_cursor'] == encode('before_id', 7)
    assert with_cursor({'items': [], 'next_offset': None})['next_cursor'] is None
    assert with_cursor({'items': [], 'next_cursor': 'native'}) is None
    assert with_cursor([1, 2]) is None


def test_repeater_sends_continue_with_cursor(client: TestClient, workspace: dict) -> None:
    tab = create(client, name='T', raw=raw('/'))
    page = client.get(f'{tabs_url()}/{tab["id"]}/sends', params={'limit': 1})

    assert page.status_code == 200, page.text
    assert 'next_cursor' in page.json() and page.json()['next_cursor'] is None

    token = encode('before_id', 10 ** 6)

    assert client.get(f'{tabs_url()}/{tab["id"]}/sends', params={'cursor': token}).status_code == 200
