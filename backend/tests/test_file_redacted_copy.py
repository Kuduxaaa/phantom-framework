"""
Redacted copies: a text file's copy masks credentials and says it came
from the original, the original keeps its text and checksum, names are
numbered when taken, Markdown notes copy into notes, and binary files
are refused.
"""

import json

import pytest
from fastapi.testclient import TestClient

from tests.annotations_support import workspace_url

TOKEN = 'Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2lnbmF0dXJlc2lnbmF0dXJl'


def test_copies_mask_credentials_and_leave_the_original(client: TestClient, workspace: dict) -> None:
    base = f'{workspace_url()}/files'
    original = client.post(base, json={'name': 'login.txt', 'text': f'GET /me\n{TOKEN}\n'}).json()

    made = client.post(f'{base}/{original["id"]}/redacted-copy')

    assert made.status_code == 201, made.text

    body = made.json()

    assert (body['file']['name'], body['file']['source'], body['file']['origin']) == ('login (redacted).txt', 'redacted', f'file:{original["id"]}')
    assert (body['original_id'], body['original_sha256'], body['changed']) == (original['id'], original['sha256'], True)

    copy_text = client.get(f'{base}/{body["file"]["id"]}/text').json()['text']
    original_text = client.get(f'{base}/{original["id"]}/text').json()['text']

    assert 'eyJhbGciOiJIUzI1NiJ9' not in copy_text and 'GET /me' in copy_text
    assert TOKEN in original_text
    assert client.get(f'{base}/{original["id"]}').json()['sha256'] == original['sha256']

    again = client.post(f'{base}/{original["id"]}/redacted-copy').json()

    assert again['file']['name'] == 'login (redacted) 2.txt'


def test_notes_copy_into_notes_and_binary_is_refused(client: TestClient, workspace: dict) -> None:
    base = f'{workspace_url()}/files'
    note = client.post(base, json={'name': 'steps.md', 'text': f'# Steps\n\n{TOKEN}\n'}).json()
    copy = client.post(f'{base}/{note["id"]}/redacted-copy').json()

    assert copy['file']['name'] == 'steps (redacted).md' and copy['file']['note_id'] is not None

    clean = client.post(base, json={'name': 'plain.txt', 'text': 'nothing secret'}).json()

    assert client.post(f'{base}/{clean["id"]}/redacted-copy').json()['changed'] is False

    uploaded = client.post(f'{base}/upload', params={'name': 'pic.png'}, content=b'\x89PNG\r\n\x1a\n' + bytes(64), headers={'Content-Type': 'application/octet-stream'})

    assert uploaded.status_code in (200, 201), uploaded.text
    assert client.post(f'{base}/{uploaded.json()["id"]}/redacted-copy').status_code in (400, 422)


@pytest.mark.parametrize('filename', ['credentials.json', 'credentials.har', 'credentials.jsonl'])
def test_copy_masks_nested_json_values(client: TestClient, workspace: dict, filename: str) -> None:
    base = f'{workspace_url()}/files'
    document = r'{"user":"researcher","p\u0061ssword":{"parts":["sample-value",17]}}'
    original_text = document
    if filename.endswith('.jsonl'):
        original_text += '\r\n{"user":"second"}\r\n'

    response = client.post(base, json={'name': filename, 'text': original_text})
    assert response.status_code == 201, response.text
    original = response.json()
    made = client.post(f'{base}/{original["id"]}/redacted-copy')
    assert made.status_code == 201, made.text
    copy = made.json()

    assert copy['changed'] is True
    assert copy['original_sha256'] == original['sha256']
    copy_text = client.get(f'{base}/{copy["file"]["id"]}/text').json()['text']
    first = json.loads(copy_text.split('\n')[0])
    assert first['user'] == 'researcher'
    assert all(value.startswith('\u2022') for value in first['password']['parts'])
    assert 'sample-value' not in copy_text
    if filename.endswith('.jsonl'):
        assert copy_text.split('\n')[1:] == ['{"user":"second"}\r', '']

    assert client.get(f'{base}/{original["id"]}/text').json()['text'] == original_text
