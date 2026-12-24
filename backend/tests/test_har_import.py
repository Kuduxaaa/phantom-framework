"""
HAR import over REST: dry-run preview counts, stored values (source,
batch, times, header order, bodies, scope), in-scope-only imports, the
single import event, body-limit truncation, refused documents and workspace
isolation.
"""

import base64
import json

from datetime import datetime

import pytest

from fastapi.testclient import TestClient

from app.config import settings
from app.core.har import document_parse
from tests.annotations_support import scoped_workspace
from tests.har_support import detail, entry, har, history, imported, upload
from tests.payloads_support import events


def mixed_file() -> dict:
    """
    Two valid in-scope entries, one out of scope, and two broken ones.
    """

    return har(
        entry(url='https://a.test/second', started='2026-11-20T10:00:05.000Z'),
        entry(url='https://b.test/other'),
        entry(request={'url': None}),
        entry(url='https://a.test/first', method='POST', started='2026-11-20T09:00:00.000Z', request={
            'headers':  [{'name': 'X-B', 'value': '2'}, {'name': 'X-A', 'value': '1'}, {'name': 'X-B', 'value': '3'}],
            'postData': {'mimeType': 'application/octet-stream', 'text': base64.b64encode(b'\x00\x01\xfe').decode(), 'encoding': 'base64'},
            'bodySize': 3,
        }),
        entry(response={'content': {'mimeType': 'text/plain', 'text': '!!', 'encoding': 'base64'}}),
    )


def test_dry_run_previews_without_storing(client: TestClient) -> None:
    """
    A dry run counts entries, valid and skipped ones with reasons, scope
    and hosts, and returns summaries, but stores nothing.
    """

    scoped_workspace(client)
    result = imported(client, mixed_file(), dry_run='true', preview=2)

    assert result['dry_run'] is True and result['batch'] is None
    assert (result['entries'], result['valid'], result['skipped']) == (5, 3, 2)
    assert (result['in_scope'], result['out_of_scope'], result['imported']) == (2, 1, 3)
    assert result['skip_reasons'] == {'request.url is missing': 1, 'response body is not valid base64': 1}
    assert [item['index'] for item in result['skipped_entries']] == [2, 4]
    assert {(host['host'], host['in_scope'], host['count']) for host in result['hosts']} == {('a.test', True, 2), ('b.test', False, 1)}
    assert [item['url'] for item in result['preview']] == ['https://a.test/second', 'https://b.test/other']
    assert result['bytes'] == len(json.dumps(mixed_file()).encode()) and result['creator'] == {'name': 'pytest', 'version': '1'}
    assert history(client) == []


def test_import_stores_flows_as_recorded(client: TestClient) -> None:
    """
    Valid entries become flows with source `import`, the import's batch
    id, their original times (in the order they ended), headers in order with
    duplicates, exact bodies and in-scope flags from the workspace scope; one
    `proxy.imported` event announces them.
    """

    scoped_workspace(client)
    subscription = client.app.state.container.bus.subscribe()

    result = imported(client, mixed_file())

    announced = [event for event in events(client, subscription) if event['type'].startswith('proxy.')]
    subscription.close()

    flows = history(client)

    assert result['imported'] == 3 and len(result['batch']) == 32
    assert announced == [{**announced[0], 'type': 'proxy.imported'}]
    assert announced[0]['data'] == {'count': 3, 'batch': result['batch'], 'actor': 'user'}
    assert [flow['path'] for flow in reversed(flows)] == ['/first', '/other', '/second']
    assert {flow['source'] for flow in flows} == {'import'} and {flow['import_batch'] for flow in flows} == {result['batch']}
    assert [flow['in_scope'] for flow in reversed(flows)] == [True, False, True]

    oldest = detail(client, flows[-1]['id'])

    assert oldest['method'] == 'POST' and oldest['url'] == 'https://a.test/first'
    assert oldest['request_headers'] == [['X-B', '2'], ['X-A', '1'], ['X-B', '3']]
    assert base64.b64decode(oldest['request_body']['content']) == b'\x00\x01\xfe'
    assert oldest['response_body']['content'] == 'hello' and oldest['status_code'] == 200 and oldest['duration_ms'] == 42
    assert datetime.fromisoformat(oldest['created_at'].replace('Z', '+00:00')).isoformat() == '2026-11-20T09:00:00.042000+00:00'


def test_in_scope_only(client: TestClient) -> None:
    """
    `in_scope_only` imports only entries the workspace scope allows.
    """

    scoped_workspace(client)
    result = imported(client, mixed_file(), in_scope_only='true')

    assert (result['valid'], result['out_of_scope'], result['imported']) == (3, 1, 2)
    assert {flow['host'] for flow in history(client)} == {'a.test'}


def test_bodies_are_truncated_like_capture(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    """
    Bodies longer than PROXY_BODY_LIMIT keep their start, their size and
    the truncation flag.
    """

    monkeypatch.setattr(settings, 'PROXY_BODY_LIMIT', 8)

    scoped_workspace(client)
    body = 'abcdefghijklmnop'
    result = imported(client, har(entry(response={'content': {'mimeType': 'text/plain', 'text': body}, 'bodySize': -1})))
    flow = detail(client, history(client)[0]['id'])

    assert result['truncated_bodies'] == 1
    assert flow['response_body']['content'] == body[:8] and flow['response_body']['truncated'] is True
    assert flow['response_size'] == len(body)


def test_invalid_documents_are_refused(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    """
    Bad JSON, JSON that is not HAR, files over the size limit and files
    with too many entries are refused with 422; nothing is stored.
    """

    scoped_workspace(client)

    assert upload(client, b'{"log": ').json()['error']['details'] == {'reason': 'invalid_json'}
    assert upload(client, {'entries': []}).json()['error']['details'] == {'reason': 'not_har'}
    assert client.post('/api/v1/flows/import').status_code == 422

    monkeypatch.setattr(document_parse, 'MAX_IMPORT_ENTRIES', 1)

    too_many = upload(client, har(entry(), entry()))

    assert too_many.status_code == 422 and too_many.json()['error']['details'] == {'limit': 1, 'entries': 2}

    monkeypatch.setattr(document_parse, 'MAX_HAR_BYTES', 100)

    oversize = upload(client, har(entry()))

    assert oversize.status_code == 422 and oversize.json()['error']['details']['limit'] == 100
    assert history(client) == []


def test_empty_and_redacted_sources(client: TestClient) -> None:
    """
    A file without valid entries stores nothing and creates no batch; a
    redacted Phantom export is flagged so its placeholders are not
    mistaken for real values.
    """

    scoped_workspace(client)
    empty = imported(client, har(entry(request={'method': None})))

    assert empty['imported'] == 0 and empty['batch'] is None and empty['skipped'] == 1

    document = har(entry())
    document['log']['_phantom'] = {'redacted': True}

    assert imported(client, document, dry_run='true')['redacted_source'] is True
