"""
Intruder results: keyset pages in every sort order and direction,
filters, full detail, saving a result to history, and CSV / JSON lines
exports under the export redaction policy.
"""

import csv
import io
import json

from typing import Any, Dict, List

import pytest

from fastapi.testclient import TestClient

from tests.intruder_support import API, action, attacks_url, create, finished, results, seed_results, target_server, template, values
from tests.websocket_support import TOKEN


def rows(count: int) -> List[Dict[str, Any]]:
    """
    Results with varied status, length, time, matches and errors.
    """

    found = []

    for index in range(count):
        found.append({
            'idx':           index,
            'status_code':   (200, 404, 500, 0)[index % 4],
            'response_size': (index * 7) % 10,
            'duration_ms':   100 - index,
            'is_match':      index % 3 == 0,
            'matched':       ['m1'] if index % 3 == 0 else [],
            'error':         'ConnectError: refused' if index % 4 == 3 else None,
            'sent':          index % 4 != 3,
        })

    return found


def page_through(client: TestClient, attack_id: int, **query: Any) -> List[int]:
    """
    Indexes of every result, read 7 at a time.
    """

    return [row['index'] for row in results(client, attack_id, limit=7, **query)]


@pytest.mark.parametrize('sort, column', [('index', 'idx'), ('status', 'status_code'), ('length', 'response_size'), ('time', 'duration_ms')])
@pytest.mark.parametrize('order', ['asc', 'desc'])
def test_keyset_pages_follow_every_sort(client: TestClient, workspace: dict, sort: str, column: str, order: str) -> None:
    """
    Pages of any size join into the full order, ties broken by index in
    the same direction.
    """

    seeded = rows(25)
    attack_id = seed_results(client, seeded)
    expected = sorted(seeded, key=lambda row: (row[column], row['idx']), reverse=order == 'desc')

    assert page_through(client, attack_id, sort=sort, order=order) == [row['idx'] for row in expected]


def test_filters_narrow_the_pages(client: TestClient, workspace: dict) -> None:
    """
    Status codes (0 = no response), matched, error and payload search
    combine with the sort.
    """

    attack_id = seed_results(client, rows(25))

    assert page_through(client, attack_id, status=[404, 500]) == [1, 2, 5, 6, 9, 10, 13, 14, 17, 18, 21, 22]
    assert page_through(client, attack_id, status=[0]) == [3, 7, 11, 15, 19, 23]
    assert page_through(client, attack_id, matched='true', order='desc') == [24, 21, 18, 15, 12, 9, 6, 3, 0]
    assert page_through(client, attack_id, error='false', matched='false') == [1, 2, 4, 5, 8, 10, 13, 14, 16, 17, 20, 22]
    assert page_through(client, attack_id, search='P1') == [1] + list(range(10, 20))
    assert page_through(client, attack_id, search='%') == []


def test_bad_cursor_and_missing_results(client: TestClient, workspace: dict) -> None:
    """
    A malformed cursor is refused; an unknown index or attack is not found.
    """

    attack_id = seed_results(client, rows(2))
    url = f'{attacks_url()}/{attack_id}/results'

    assert client.get(url, params={'after': 'nope'}).status_code == 422
    assert client.get(f'{url}/7').status_code == 404
    assert client.get(f'{attacks_url()}/999/results').status_code == 404


def test_detail_and_save_to_history(client: TestClient, workspace: dict) -> None:
    """
    A result shows the request sent and the response received; saving it
    writes one flow with source `intruder`; a request never sent cannot
    be saved.
    """

    with target_server() as target:
        attack = create(
            client, target,
            template     = template('/echo?q=§x§', 'POST', ['Content-Type: text/plain'], 'body §b§'),
            strategy     = 'battering_ram',
            payload_sets = [values('aGk=', '!!', processing=[{'op': 'base64_decode'}])],
        )

        action(client, attack['id'], 'start')
        finished(client, attack['id'])
        origin = target.origin

    base =f'{attacks_url()}/{attack["id"]}/results'
    detail = client.get(f'{base}/0').json()
    saved = client.post(f'{base}/0/save')
    refused = client.post(f'{base}/1/save')
    history = client.get(f'{API}/flows').json()

    assert detail['url'] == f'{origin}/echo?q=hi' and detail['payloads'][1] == {'position': '2', 'value': 'hi', 'captured': False}
    assert detail['request_headers'] == [['Host', '127.0.0.1'], ['Content-Type', 'text/plain'], ['Content-Length', '7']]
    assert detail['request_body']['content'] == 'body hi' and detail['request_size'] == 7
    assert json.loads(detail['response_body']['content'])['method'] == 'POST' and detail['mime_type'] == 'application/json'
    assert saved.status_code == 201 and saved.json()['source'] == 'intruder' and saved.json()['in_scope']
    assert saved.json()['url'] == detail['url'] and saved.json()['status_code'] == 200
    assert refused.status_code == 409
    assert [flow['source'] for flow in history] == ['intruder']


def test_saved_result_keeps_the_address_as_sent(client: TestClient, workspace: dict) -> None:
    """
    A `#` and dot segments went out as typed, so history shows them too.
    """

    attack_id = seed_results(client, [{'idx': 0, 'sent': True, 'url': 'http://127.0.0.1/a/../b?q=before#after'}])
    saved = client.post(f'{attacks_url()}/{attack_id}/results/0/save').json()

    assert (saved['path'], saved['query']) == ('/a/../b', 'q=before#after')


def export(client: TestClient, attack_id: int, **query: Any):
    """
    Request an export.
    """

    return client.get(f'{attacks_url()}/{attack_id}/results/export', params=query)


def secret_rows() -> List[Dict[str, Any]]:
    """
    Results carrying a token, a captured payload and an ordinary one.
    """

    return [
        {'idx': 0, 'payloads': [{'position': '1', 'value': TOKEN, 'captured': False}], 'payload_text': TOKEN, 'url': f'http://127.0.0.1/?access_token={TOKEN}', 'status_code': 200},
        {'idx': 1, 'payloads': [{'position': '1', 'value': 'sid-1234', 'captured': True}], 'payload_text': 'sid-1234', 'url': 'http://127.0.0.1/a/sid-1234', 'status_code': 403},
        {'idx': 2, 'payloads': [{'position': '1', 'value': "' OR 1=1--", 'captured': False}], 'payload_text': "' OR 1=1--", 'error': 'ReadTimeout: x', 'sent': True},
    ]


def test_exports_are_redacted_by_default(client: TestClient, workspace: dict) -> None:
    """
    CSV and JSON lines mask tokens and captured payloads by default and
    keep ordinary attack strings; reveal is refused under the policy.
    """

    attack_id = seed_results(client, secret_rows())

    as_csv = export(client, attack_id)
    as_lines = export(client, attack_id, format='jsonl', status=[200, 403])
    refused = export(client, attack_id, reveal='true')

    table = list(csv.reader(io.StringIO(as_csv.text)))
    lines = [json.loads(line) for line in as_lines.text.splitlines()]

    assert as_csv.headers['x-phantom-redacted'] == 'true' and as_csv.headers['content-type'].startswith('text/csv')
    assert 'attachment; filename="phantom-attack-' in as_csv.headers['content-disposition']
    assert table[0] == ['index', 'payload_1', 'method', 'url', 'status_code', 'length', 'duration_ms', 'matched', 'error', 'sent', 'attempts']
    assert len(table) == 4 and TOKEN not in as_csv.text and 'sid-1234' not in as_csv.text and "' OR 1=1--" in as_csv.text
    assert [line['index'] for line in lines] == [0, 1] and lines[1]['payloads'][0]['value'].startswith('•••••••• (captured, 8 chars)')
    assert TOKEN not in as_lines.text
    assert refused.status_code == 403


def test_exports_follow_ask_and_reveal_modes(client: TestClient, workspace: dict) -> None:
    """
    With `ask`, a choice is required; revealing returns values as stored.
    """

    attack_id = seed_results(client, secret_rows())
    client.put(f'{API}/settings/redaction', json={'export': {'mode': 'ask'}})

    unanswered = export(client, attack_id)
    revealed = export(client, attack_id, format='jsonl', reveal='true')
    masked = export(client, attack_id, format='jsonl', reveal='false')

    assert unanswered.status_code == 409
    assert revealed.headers['x-phantom-redacted'] == 'false' and TOKEN in revealed.text and 'sid-1234' in revealed.text
    assert masked.headers['x-phantom-redacted'] == 'true' and TOKEN not in masked.text


def test_baseline_row_is_excluded_from_pages_and_sortable_by_distance(client: TestClient, workspace: dict) -> None:
    """
    A stored baseline (idx -1) is left out of the paged results and
    returned as `original`; `sort=distance` orders rows by how far their
    length is from the baseline's.
    """

    data = rows(6)
    attack_id = seed_results(client, data + [{
        'idx':           -1,
        'status_code':   200,
        'response_size': 5,
        'duration_ms':   50,
        'sent':          True,
    }])

    base = f"{attacks_url()}/{attack_id}/results"
    page = client.get(base, params={'limit': 1000}).json()

    assert all(item['index'] >= 0 for item in page['items'])
    assert page['original'] is not None and page['original']['index'] == -1 and page['original']['length'] == 5

    original = client.get(f'{base}/original')

    assert original.status_code == 200 and original.json()['length'] == 5

    distant = client.get(base, params={'sort': 'distance', 'order': 'desc', 'limit': 1000}).json()
    gaps = [abs(item['length'] - 5) for item in distant['items']]

    assert gaps == sorted(gaps, reverse=True) and len(gaps) == 6
