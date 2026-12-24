"""
Input that used to end in an internal error: header bytes that are not
UTF-8, ids larger than the database can hold, IPv6 addresses in recorded
URLs, and addresses that cannot be parsed.
"""

import json

from fastapi.testclient import TestClient

from app.core.findings.dedupe import normal_url
from app.core.wire_text import storable
from app.models import ProxyFlow
from tests.annotations_support import seed_flows


def test_undecodable_header_bytes_stay_readable(client: TestClient, vault: dict) -> None:
    raw = b'caf\xe9'.decode('utf-8', 'surrogateescape')
    flow_id = seed_flows(client, vault['id'], [{'response_headers': [['X-Latin', raw], ['X-Plain', 'yes']]}])[0]
    base = f'/api/v1/vaults/{vault["id"]}/flows'

    assert storable(raw) == 'café' and storable('ж') == 'ж' and storable('\ud800') == '?'

    shown = client.get(f'{base}/{flow_id}')
    exported = client.get(f'{base}/export.har', params={'ids': flow_id})

    assert shown.status_code == 200 and ['X-Latin', 'café'] in [list(pair) for pair in shown.json()['response_headers']]
    assert exported.status_code == 200 and 'café' in json.dumps(exported.json(), ensure_ascii=False)


def test_numbers_beyond_the_database_are_malformed_values(client: TestClient, vault: dict) -> None:
    huge = '9' * 23

    for path in (f'/vaults/{vault["id"]}/findings/{huge}', f'/vaults/{vault["id"]}/flows/{huge}', f'/vaults/{huge}', f'/signatures/{huge}'):
        answer = client.get(f'/api/v1{path}')

        assert answer.status_code == 422 and answer.json()['error']['code'] == 'invalid_value', path


def test_ipv6_urls_are_bracketed() -> None:
    flow = ProxyFlow(method='GET', scheme='http', host='::1', port=18003, path='/six', query='a=1')

    assert flow.url == 'http://[::1]:18003/six?a=1'
    assert ProxyFlow(method='GET', scheme='https', host='::1', port=443, path='/', query=None).url == 'https://[::1]/'
    assert ProxyFlow(method='OPTIONS', scheme='http', host='app.test', port=80, path='*', query=None).url == 'http://app.test/*'
    assert '[::1]:18003' in normal_url('http://[::1]:18003/six')


def test_malformed_addresses_are_refused(client: TestClient, vault: dict) -> None:
    for url in ('http://[::1', 'http://', 'http://[zz]/'):
        answer = client.post(f'/api/v1/vaults/{vault["id"]}/replay', json={'method': 'GET', 'url': url})

        assert answer.status_code == 422 and answer.json()['error']['code'] == 'invalid_value', (url, answer.text)
