"""
Out-of-band callbacks: the store's limits, the public endpoint (records
only minted tokens and answers the same either way), the management API,
and a signature that finds a blind SSRF through a callback.
"""

import asyncio
import time

from typing import Any, Dict, Optional
from urllib.parse import parse_qs, urlsplit


from fastapi.testclient import TestClient

from app.core.oob import MAX_PER_TOKEN, Interaction, OobStore
from app.core.scanners.signature_scanner import SignatureScanner


def interaction(token: str, path: str = '/') -> Interaction:
    return Interaction(token=token, protocol='http', method='GET', path=path, headers=(('Host', 'x'),), body='', remote='10.0.0.1', at=time.time())


def test_store_keeps_only_minted_tokens_within_limits() -> None:
    store = OobStore('https://phantom.example.com/')

    assert store.available
    token = store.mint('probe')

    assert store.url(token) == f'https://phantom.example.com/api/v1/oob/{token}'
    assert store.host_form(token) == f'phantom.example.com/api/v1/oob/{token}'
    assert store.record(interaction('never-minted')) is False

    for index in range(MAX_PER_TOKEN + 5):
        store.record(interaction(token, f'/{index}'))

    assert len(store.interactions(token)) == MAX_PER_TOKEN

    store.forget(token)

    assert store.interactions(token) == []
    assert OobStore(None).available is False


def test_wait_returns_when_a_callback_arrives() -> None:
    store = OobStore('https://p.example')
    token = store.mint()

    async def scenario() -> int:
        async def later() -> None:
            await asyncio.sleep(0.1)
            store.record(interaction(token))

        task = asyncio.create_task(later())
        started = time.monotonic()
        found = await store.wait(token, 5)
        await task

        assert time.monotonic() - started < 2

        return len(found)

    assert asyncio.run(scenario()) == 1


def test_public_endpoint_and_management(client: TestClient) -> None:
    """
    Without a public address no URL is handed out; with one, a callback to
    a minted token is recorded with its method, path, query and body, an
    unknown token gets the same answer and is not kept, and a forgotten
    token stops recording.
    """

    assert client.get('/api/v1/oob-status').json() == {'available': False, 'base_url': None}
    assert client.post('/api/v1/oob-tokens', json={'label': 'x'}).status_code == 503

    client.app.state.container.oob.public_url = 'https://phantom.example.com'

    minted = client.post('/api/v1/oob-tokens', json={'label': 'manual'}).json()
    token = minted['token']

    assert minted['url'] == f'https://phantom.example.com/api/v1/oob/{token}'

    answer = client.post(f'/api/v1/oob/{token}/hook?id=7', content=b'leaked=1', headers={'X-Probe': 'yes'})
    unknown = client.get('/api/v1/oob/deadbeef')

    assert answer.status_code == unknown.status_code == 200
    assert answer.text == unknown.text == 'ok'

    detail = client.get(f'/api/v1/oob-tokens/{token}').json()

    assert detail['interactions'] == 1
    assert detail['items'][0]['method'] == 'POST'
    assert detail['items'][0]['path'] == '/hook?id=7'
    assert detail['items'][0]['body'] == 'leaked=1'
    assert ['x-probe', 'yes'] in detail['items'][0]['headers']
    assert [item['token'] for item in client.get('/api/v1/oob-tokens').json()] == [token]

    assert client.delete(f'/api/v1/oob-tokens/{token}').status_code == 204
    assert client.get(f'/api/v1/oob-tokens/{token}').status_code == 404


class SsrfLab:
    """
    A stand-in HTTP client for a target with a blind SSRF in `/fetch?url=`:
    when asked for that path, the 'server' requests the given URL, which
    lands in the store as a callback; the response shows nothing.
    """

    def __init__(self, store: OobStore):
        self.store = store
        self.sent = []

    async def request(self, method: str, url: str, headers: Optional[Dict[str, str]] = None, body: Any = None, **_: Any) -> Dict[str, Any]:
        self.sent.append(url)
        parts = urlsplit(url)
        target = parse_qs(parts.query).get('url', [''])[0]

        if parts.path == '/fetch' and '/api/v1/oob/' in target:
            token = target.rsplit('/api/v1/oob/', 1)[1].split('/', 1)[0]
            self.store.record(interaction(token, '/'))

        return {'url': url, 'status_code': 200, 'headers': {}, 'body': 'queued', 'raw': ''}

    async def close(self) -> None:
        return None


BLIND = {
    'id':   'blind-ssrf-test',
    'name': 'Blind SSRF',
    'requests': [{
        'method':   'GET',
        'path':     ['{{BaseURL}}/fetch?url=http://{{interactsh-url}}'],
        'matchers': [{'type': 'word', 'part': 'interactsh_protocol', 'words': ['http']}],
    }],
}


def test_signature_finds_a_blind_ssrf_through_a_callback() -> None:
    store = OobStore('https://phantom.example.com')
    lab = SsrfLab(store)
    scanner = SignatureScanner(http_client=lab, oob=store)
    scanner.OOB_WAIT = 1.0

    result = asyncio.run(scanner.scan_with_signature(BLIND, 'http://target.test'))

    assert result['matched'] is True
    assert result['results'][0]['oob'][0]['protocol'] == 'http'
    assert 'phantom.example.com/api/v1/oob/' in lab.sent[0]


def test_signature_without_callback_is_skipped_or_quiet() -> None:
    skipped = asyncio.run(SignatureScanner(http_client=SsrfLab(OobStore(None)), oob=OobStore(None)).scan_with_signature(BLIND, 'http://target.test'))

    assert skipped['skipped'] is True
    assert 'PHANTOM_OOB_URL' in skipped['error']

    store = OobStore('https://phantom.example.com')

    class Safe(SsrfLab):
        async def request(self, method: str, url: str, **kwargs: Any) -> Dict[str, Any]:
            return {'url': url, 'status_code': 200, 'headers': {}, 'body': '', 'raw': ''}

    scanner = SignatureScanner(http_client=Safe(store), oob=store)
    scanner.OOB_WAIT = 0.2

    assert asyncio.run(scanner.scan_with_signature(BLIND, 'http://target.test'))['matched'] is False
