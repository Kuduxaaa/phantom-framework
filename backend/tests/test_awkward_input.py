"""
Input that used to end in an internal error: header bytes that are not
UTF-8, ids larger than the database can hold, IPv6 addresses in recorded
URLs, addresses that cannot be parsed, dates and time zones that do not
exist. Whatever goes wrong, the answer has the one error shape.
"""

import json

from fastapi.testclient import TestClient
from sqlalchemy.exc import DataError

from app.config import Settings
from app.core.findings.dedupe import normal_url
from app.core.wire_text import storable
from app.main import create_app
from app.models import ProxyFlow
from app.services.notifications import QUIET_KEY
from app.services.setting_service import SettingService
from tests.annotations_support import seed_flows


def test_undecodable_header_bytes_stay_readable(client: TestClient, workspace: dict) -> None:
    raw = b'caf\xe9'.decode('utf-8', 'surrogateescape')
    flow_id = seed_flows(client, [{'response_headers': [['X-Latin', raw], ['X-Plain', 'yes']]}])[0]
    base = '/api/v1/flows'

    assert storable(raw) == 'café' and storable('ж') == 'ж' and storable('\ud800') == '?'

    shown = client.get(f'{base}/{flow_id}')
    exported = client.get(f'{base}/export.har', params={'ids': flow_id})

    assert shown.status_code == 200 and ['X-Latin', 'café'] in [list(pair) for pair in shown.json()['response_headers']]
    assert exported.status_code == 200 and 'café' in json.dumps(exported.json(), ensure_ascii=False)


def test_numbers_beyond_the_database_are_malformed_values(client: TestClient, workspace: dict) -> None:
    huge = '9' * 23

    for path in (f'/findings/{huge}', f'/flows/{huge}', f'/signatures/{huge}'):
        answer = client.get(f'/api/v1{path}')

        assert answer.status_code == 422 and answer.json()['error']['code'] == 'invalid_value', path


def test_ipv6_urls_are_bracketed() -> None:
    flow = ProxyFlow(method='GET', scheme='http', host='::1', port=18003, path='/six', query='a=1')

    assert flow.url == 'http://[::1]:18003/six?a=1'
    assert ProxyFlow(method='GET', scheme='https', host='::1', port=443, path='/', query=None).url == 'https://[::1]/'
    assert ProxyFlow(method='OPTIONS', scheme='http', host='app.test', port=80, path='*', query=None).url == 'http://app.test/*'
    assert '[::1]:18003' in normal_url('http://[::1]:18003/six')


def test_malformed_addresses_are_refused(client: TestClient, workspace: dict) -> None:
    for url in ('http://[::1', 'http://', 'http://[zz]/'):
        answer = client.post('/api/v1/replay', json={'method': 'GET', 'url': url})

        assert answer.status_code == 422 and answer.json()['error']['code'] == 'invalid_value', (url, answer.text)


def test_dates_and_zones_that_do_not_exist_are_refused(client: TestClient, workspace: dict) -> None:
    window = {'start': '22:00', 'end': '06:00'}

    for body in ({'until': '0001-01-01T00:00:00+14:00'}, {'daily': {**window, 'tz': 'Mars/Olympus'}}, {'daily': {**window, 'tz': 'Europe'}}):
        answer = client.put('/api/v1/notifications/quiet', json=body)

        assert answer.status_code == 422 and answer.json()['error']['code'] == 'invalid_value', (body, answer.text)

    assert client.put('/api/v1/notifications/quiet', json={'daily': {**window, 'tz': 'Asia/Tbilisi'}}).status_code == 200


def test_a_stored_zone_that_no_longer_exists_reads_as_utc(client: TestClient, workspace: dict) -> None:
    async def store() -> None:
        async with client.app.state.container.session_factory() as session:
            await SettingService(session, client.app.state.container.bus).set(QUIET_KEY, {'daily': {'start': '22:00', 'end': '06:00', 'tz': 'Gone/Zone'}})

    client.portal.call(store)

    assert client.get('/api/v1/notifications/quiet').json()['daily']['tz'] == 'UTC'


def test_every_failure_has_the_same_shape(settings: Settings) -> None:
    """
    No such route, a wrong method, an unknown host, a value the database
    refuses and a fault of the application itself, which says nothing of
    what went wrong.
    """

    app = create_app(settings)

    @app.get('/refused')
    async def refused() -> None:
        raise DataError('INSERT', {'cookie': 's3cret'}, Exception('integer out of range'))

    @app.get('/broken')
    async def broken() -> None:
        raise RuntimeError('s3cret')

    client = TestClient(app, raise_server_exceptions=False)
    answers = {
        (404, 'not_found'):          client.get('/api/v1/nothing-here'),
        (405, 'method_not_allowed'): client.put('/refused'),
        (400, 'invalid_host'):       client.get('/broken', headers={'Host': 'evil.test'}),
        (422, 'invalid_value'):      client.get('/refused'),
        (500, 'internal_error'):     client.get('/broken'),
    }

    for (status, code), answer in answers.items():
        assert (answer.status_code, answer.json()['error']['code']) == (status, code)
        assert set(answer.json()['error']) == {'code', 'message', 'details'} and 's3cret' not in answer.text

    assert answers[(405, 'method_not_allowed')].headers['allow'] == 'GET'
