"""
Payload import and export REST tests: preview without saving, separators,
encodings, CSV and JSON, explicit options, append and replace, limits, and
the three export formats round-tripping through the importer.
"""

import base64
import json

from fastapi.testclient import TestClient

from app.core.payloads.limits import MAX_IMPORT_BYTES
from tests.payloads_support import append, base, create, values


def b64(data: bytes) -> str:
    """
    Base64 text of bytes.
    """

    return base64.b64encode(data).decode('ascii')


def test_preview_parses_without_saving(client: TestClient, workspace: dict) -> None:
    """
    A preview reports counts, the first values, the encoding and whether
    the result fits, and stores nothing.
    """

    prefix = base()
    collection = create(client, 'Target')
    append(client, collection, ['b'])

    preview = client.post(f'{prefix}/import/preview', json={
        'content_base64': b64('a\r\n b\r\n\r\na\r\nb\r\n'.encode('utf-8')),
        'collection_id':  collection['id'],
        'preview_items':  2,
    }).json()

    assert preview['encoding'] == 'utf-8' and preview['bytes'] == 15
    assert (preview['parsed'], preview['count'], preview['empties'], preview['duplicates']) == (5, 5, 1, 1)
    assert preview['existing_duplicates'] == 1
    assert preview['items'] == ['a', ' b'] and preview['truncated'] is True
    assert preview['fits'] is True

    trimmed = client.post(f'{prefix}/import/preview', json={
        'content':       'a\n b\n\na\nb\n',
        'trim':          True,
        'drop_empty':    True,
        'dedupe':        True,
        'collection_id': collection['id'],
    }).json()

    assert trimmed['items'] == ['a'] and trimmed['count'] == 1 and trimmed['trimmed'] == 1
    assert client.get(f'{prefix}/collections/{collection["id"]}').json()['item_count'] == 1


def test_preview_custom_separators_and_encodings(client: TestClient, workspace: dict) -> None:
    """
    Custom delimiters with escapes, presets, and non-UTF-8 files.
    """

    url = f'{base()}/import/preview'

    def preview(**fields) -> dict:
        """
        Run one preview that must succeed.
        """

        response = client.post(url, json=fields)

        assert response.status_code == 200, response.text

        return response.json()

    assert preview(content='a||b||c', separator='custom', delimiter='||')['items'] == ['a', 'b', 'c']
    assert preview(content='a\r\nb\nc', separator='custom', delimiter='\\r\\n')['items'] == ['a', 'b\nc']
    assert preview(content='a\0b\0', separator='null')['items'] == ['a', 'b']
    assert preview(content='a\tb', separator='tab')['items'] == ['a', 'b']
    assert preview(content='a;b', separator='semicolon')['items'] == ['a', 'b']
    assert preview(content='a\x1eb', separator='custom', delimiter='\\x1e')['items'] == ['a', 'b']

    latin = preview(content_base64=b64('café\nnaïve'.encode('latin-1')))

    assert latin['encoding'] == 'latin-1' and latin['items'] == ['café', 'naïve']
    assert preview(content_base64=b64('x\ny'.encode('utf-16')))['items'] == ['x', 'y']

    refused = client.post(url, json={'content': 'a', 'separator': 'custom', 'delimiter': '\\q'})

    assert refused.status_code == 422 and refused.json()['error']['details']['field'] == 'delimiter'
    assert client.post(url, json={'content': 'a', 'content_base64': b64(b'a')}).status_code == 422
    assert client.post(url, json={'content_base64': '***'}).status_code == 422
    assert client.post(url, json={'content_base64': b64(b'\xff'), 'encoding': 'utf-8'}).status_code == 422


def test_import_csv_and_json(client: TestClient, workspace: dict) -> None:
    """
    CSV takes one column (by index or header name); JSON takes arrays.
    """

    prefix = base()
    collection = create(client, 'Creds')
    url = f'{prefix}/collections/{collection["id"]}/import'

    csv_result = client.post(url, json={
        'content':    'user,pass\nadmin,"p,1"\nroot,toor\n',
        'format':     'csv',
        'csv_column': 'pass',
        'csv_header': True,
        'filename':   'creds.csv',
    }).json()

    assert csv_result['imported'] == 2
    assert client.post(url, json={'content': 'a;b\n', 'format': 'csv', 'separator': 'semicolon', 'csv_column': 1}).json()['imported'] == 1

    json_result = client.post(url, json={'content': json.dumps(['<svg>', ' x ', 7]), 'format': 'json', 'origin': 'clipboard'}).json()

    assert json_result['imported'] == 3
    assert values(client, collection) == ['p,1', 'toor', 'b', '<svg>', ' x ', '7']

    items = client.get(f'{prefix}/collections/{collection["id"]}/items').json()['items']

    assert items[0]['source'] == {'kind': 'import', 'ref': 'creds.csv', 'flow_id': None, 'part': None}
    assert items[-1]['source']['kind'] == 'clipboard'
    assert client.post(url, json={'content': '{"no": 1}', 'format': 'json'}).status_code == 422


def test_import_modes_dedupe_against_collection_and_limits(client: TestClient, workspace: dict) -> None:
    """
    Append keeps existing items (skipping known values with dedupe);
    replace swaps the items in one transaction; over-limit imports fail
    without changing anything.
    """

    prefix = base()
    collection = create(client, 'Words')
    append(client, collection, ['admin', 'guest'])
    url = f'{prefix}/collections/{collection["id"]}/import'

    appended = client.post(url, json={'content': 'root\nadmin\nroot\n', 'dedupe': True}).json()

    assert (appended['imported'], appended['skipped_duplicates']) == (1, 2)
    assert values(client, collection) == ['admin', 'guest', 'root']

    replaced = client.post(url, json={'content': 'x\ny', 'mode': 'replace'}).json()

    assert (replaced['imported'], replaced['replaced']) == (2, 3)
    assert values(client, collection) == ['x', 'y']

    too_long = client.post(url, json={'content': 'ok\n' + 'z' * 70_000, 'mode': 'replace'})

    assert too_long.status_code == 422
    assert values(client, collection) == ['x', 'y']

    oversized = client.post(url, json={'content_base64': b64(b'a' * (MAX_IMPORT_BYTES + 1))})

    assert oversized.status_code == 422
    assert values(client, collection) == ['x', 'y']


def test_export_formats_round_trip(client: TestClient, workspace: dict) -> None:
    """
    TXT uses the chosen separator; JSON and CSV keep every value exactly
    and import back into an identical collection.
    """

    prefix = base()
    collection = create(client, 'Export me!', tags=['t'])
    stored = ['a', ' spaced ', '', 'comma,quote"', 'multi\nline', 'ünïcode ✓']
    append(client, collection, stored)
    url = f'{prefix}/collections/{collection["id"]}/export'

    text = client.get(url, params={'format': 'txt', 'separator': 'custom', 'delimiter': '\\0'})

    assert text.status_code == 200
    assert text.headers['content-type'].startswith('text/plain')
    assert text.headers['content-disposition'] == 'attachment; filename="Export-me.txt"'
    assert text.text == '\0'.join(stored)
    assert client.get(url, params={'format': 'txt', 'separator': 'comma'}).text == ','.join(stored)

    document = client.get(url, params={'format': 'json'})
    exported = document.json()

    assert exported['collection']['name'] == 'Export me!' and exported['collection']['tags'] == ['t']
    assert [item['value'] for item in exported['items']] == stored
    assert exported['items'][0]['source']['kind'] == 'manual'

    csv_text = client.get(url, params={'format': 'csv'}).text

    for format, content, extra in (('json', document.text, {}), ('csv', csv_text, {'csv_column': 'value', 'csv_header': True})):
        copy = create(client, f'From {format}')
        response = client.post(f'{prefix}/collections/{copy["id"]}/import', json={'content': content, 'format': format, **extra})

        assert response.status_code == 200, response.text
        assert values(client, copy) == stored

    assert client.get(url, params={'format': 'xml'}).status_code == 422
    assert client.get(f'{prefix}/collections/999/export').status_code == 404
