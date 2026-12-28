"""
HAR export over REST: the export redaction policy (redact, ask,
reveal), download headers, truncated, binary and coded bodies, filters
(tag, saved view, ids) and workspace isolation.
"""

import base64
import gzip
import json

from datetime import datetime, timezone
from typing import Any, Dict, List

from fastapi.testclient import TestClient

from tests.annotations_support import annotate, seed_flows, tag, workspace_url
from tests.har_support import SECRET, TOKEN, export, exported, set_export


PNG = b'\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\xff\xfe'

DOCUMENT = json.dumps({'user': 'alice', 'password': SECRET}).encode()


def secret_flow(**overrides: Any) -> Dict[str, Any]:
    """
    Column values of a flow carrying credentials in its URL, headers and
    bodies.
    """

    return {
        'method':           'POST',
        'path':             '/login',
        'query':            f'next=%2Fhome&access_token={SECRET}',
        'http_version':     'HTTP/1.1',
        'request_headers':  [
            ['Content-Type', 'application/json'],
            ['Authorization', f'Bearer {TOKEN}'],
            ['Cookie', f'theme=dark; session={SECRET}'],
        ],
        'request_body':     DOCUMENT,
        'request_size':     len(DOCUMENT),
        'response_headers': [['Content-Type', 'application/json'], ['Set-Cookie', f'session={SECRET}; Path=/; HttpOnly']],
        'response_body':    DOCUMENT,
        'response_size':    len(DOCUMENT),
        'duration_ms':      120,
        **overrides,
    }


def entries(document: Dict[str, Any]) -> List[Dict[str, Any]]:
    """
    The entries of a HAR document.
    """

    return document['log']['entries']


def test_export_is_redacted_by_default(client: TestClient, workspace: dict) -> None:
    """
    The default policy masks credentials in the URL, query string,
    headers, derived cookies and both bodies; names stay readable, and
    `reveal=true` is refused.
    """

    seed_flows(client, [secret_flow()])

    response, document = exported(client)
    item = entries(document)[0]

    assert SECRET not in response.text and TOKEN not in response.text
    assert response.headers['x-phantom-redacted'] == 'true' and document['log']['_phantom']['redacted'] is True
    assert item['request']['url'].startswith('https://app.test/login?next=%2Fhome&access_token=')
    assert [cookie['name'] for cookie in item['request']['cookies']] == ['theme', 'session']
    assert all(cookie['value'].startswith('••••••••') for cookie in item['request']['cookies'])
    assert item['response']['cookies'][0]['name'] == 'session' and item['response']['cookies'][0]['httpOnly'] is True
    assert json.loads(item['request']['postData']['text'])['user'] == 'alice'
    assert item['request']['headers'][1]['value'].startswith('Bearer ')
    assert export(client, reveal='true').status_code == 403


def test_ask_policy_needs_a_choice(client: TestClient, workspace: dict) -> None:
    """
    With `ask`, an export without `reveal` is a 409 conflict; the user's
    choice decides either way.
    """

    seed_flows(client, [secret_flow()])
    set_export(client, 'ask')

    refused = export(client)

    assert refused.status_code == 409 and refused.json()['error']['details']['policy'] == 'redaction.export'

    revealed, _ = exported(client, reveal='true')
    masked, _ = exported(client, reveal='false')

    assert SECRET in revealed.text and TOKEN in revealed.text and revealed.headers['x-phantom-redacted'] == 'false'
    assert SECRET not in masked.text and masked.headers['x-phantom-redacted'] == 'true'


def test_reveal_policy_exports_stored_values(client: TestClient, workspace: dict) -> None:
    """
    With `reveal`, the stored values are exported; `reveal=false` masks
    one export.
    """

    seed_flows(client, [secret_flow()])
    set_export(client, 'reveal')

    response, document = exported(client)
    item = entries(document)[0]

    assert item['request']['headers'][1] == {'name': 'Authorization', 'value': f'Bearer {TOKEN}'}
    assert {'name': 'access_token', 'value': SECRET} in item['request']['queryString']
    assert json.loads(item['response']['content']['text'])['password'] == SECRET
    assert SECRET not in export(client, reveal='false').text


def test_download_headers_and_log_fields(client: TestClient, workspace: dict) -> None:
    """
    The file is an attachment named after the workspace and the date, never
    sniffed or cached, with the HAR 1.2 log fields and `_phantom` data.
    """

    auth = tag(client, 'auth')
    flow_id = seed_flows(client, [{'status_code': 404}])[0]

    annotate(client, 'flow', flow_id, bookmarked=True, tag_ids=[auth['id']])

    response, document = exported(client)
    item = entries(document)[0]

    assert response.headers['content-disposition'] == f'attachment; filename="phantom-lab-{datetime.now(timezone.utc):%Y-%m-%d}.har"'
    assert response.headers['x-content-type-options'] == 'nosniff' and response.headers['cache-control'] == 'no-store'
    assert response.headers['x-phantom-entries'] == '1'
    assert document['log']['version'] == '1.2' and document['log']['creator']['name'] == 'Phantom'
    assert item['response']['status'] == 404 and item['response']['statusText'] == 'Not Found'
    assert item['cache'] == {} and item['timings']['send'] == 0
    assert item['_phantom']['flow_id'] == flow_id and item['_phantom']['source'] == 'proxy'
    assert item['_phantom']['bookmarked'] is True and item['_phantom']['tags'] == ['auth']
    assert item['_phantom']['in_scope'] is True


def test_truncated_and_binary_bodies(client: TestClient, workspace: dict) -> None:
    """
    A truncated body is marked in `comment` and `_phantom.truncated`; a
    binary body is base64 and decodes to the stored bytes.
    """

    seed_flows(client, [
        {'response_headers': [['Content-Type', 'text/plain']], 'response_body': b'abc', 'response_size': 9000, 'response_truncated': True},
        {'response_headers': [['Content-Type', 'image/png']], 'response_body': PNG, 'response_size': len(PNG)},
    ])

    _, document = exported(client)
    truncated, binary = entries(document)

    assert truncated['_phantom']['truncated'] == {'request': False, 'response': True}
    assert '9,000 bytes' in truncated['comment'] and 'truncated' in truncated['response']['content']['comment']
    assert truncated['response']['bodySize'] == 9000 and truncated['response']['content']['text'] == 'abc'
    assert binary['response']['content']['encoding'] == 'base64' and binary['response']['content']['mimeType'] == 'image/png'
    assert base64.b64decode(binary['response']['content']['text']) == PNG
    assert 'comment' not in binary


def test_coded_bodies_decoded_or_raw(client: TestClient, workspace: dict) -> None:
    """
    Bodies are decoded by default. `decoded=false` writes the stored
    gzip bytes as base64 when revealing, and decoded text when redacting,
    because coded bytes cannot be masked.
    """

    coded = gzip.compress(b'{"ok":true}')

    seed_flows(client, [{
        'response_headers': [['Content-Type', 'application/json'], ['Content-Encoding', 'gzip']],
        'response_body':    coded,
        'response_size':    len(coded),
    }])

    item = entries(exported(client)[1])[0]

    assert item['response']['content']['text'] == '{"ok":true}' and item['_phantom']['decoded']['response'] is True

    item = entries(exported(client, decoded='false')[1])[0]

    assert item['response']['content']['text'] == '{"ok":true}' and item['_phantom']['decoded']['response'] is True

    set_export(client, 'reveal')

    item = entries(exported(client, decoded='false')[1])[0]
    content = item['response']['content']

    assert content['encoding'] == 'base64' and content['mimeType'] == 'application/octet-stream'
    assert base64.b64decode(content['text']) == coded and item['_phantom']['decoded']['response'] is False


def test_filters_tag_view_and_ids(client: TestClient, workspace: dict) -> None:
    """
    The filters of the history, saved views and id selections pick the
    exported flows, oldest first.
    """

    auth = tag(client, 'auth')
    ids = seed_flows(client, [
        {'path': '/a', 'method': 'GET'},
        {'path': '/b', 'method': 'POST'},
        {'path': '/c', 'method': 'POST', 'status_code': 500},
    ])

    annotate(client, 'flow', ids[0], tag_ids=[auth['id']])
    annotate(client, 'flow', ids[2], tag_ids=[auth['id']])

    view = client.post(f'{workspace_url()}/views', json={'name': 'Posts', 'query': {'v': 1, 'methods': ['POST']}}).json()

    def paths(**params: Any) -> List[str]:
        """
        Paths of the exported entries.
        """

        return [item['_phantom']['flow_id'] for item in entries(exported(client, **params)[1])]

    assert paths() == ids
    assert paths(tag=auth['id']) == [ids[0], ids[2]]
    assert paths(view_id=view['id']) == [ids[1], ids[2]]
    assert paths(view_id=view['id'], status_class=5) == [ids[2]]
    assert paths(ids=[ids[2], ids[0]]) == [ids[0], ids[2]]


def test_redacted_har_omits_bodies_with_unknown_content_codings(client: TestClient, workspace: dict) -> None:
    stored = b'unreadable stored bytes'
    headers = [['Content-Type', 'application/json'], ['Content-Encoding', 'identity'], ['Content-Encoding', 'unrecognized']]
    seed_flows(client, [secret_flow(
        request_headers=headers, request_body=stored, request_size=len(stored),
        response_headers=headers, response_body=stored, response_size=len(stored),
    )])

    _, document = exported(client, decoded=False)
    item = entries(document)[0]
    assert 'postData' not in item['request']
    assert 'text' not in item['response']['content']
    assert item['_phantom']['body_omitted'] == {'request': True, 'response': True}
    assert 'could not be decoded' in item['comment']
    assert item['request']['bodySize'] == item['response']['bodySize'] == len(stored)

    set_export(client, 'reveal')
    _, document = exported(client, decoded=False)
    item = entries(document)[0]
    assert base64.b64decode(item['request']['postData']['text']) == stored
    assert base64.b64decode(item['response']['content']['text']) == stored
    assert 'body_omitted' not in item['_phantom']
