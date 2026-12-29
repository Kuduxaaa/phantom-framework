"""
The egress guard: address classes (IPv4, IPv6, mapped and NAT64 forms),
remote and local rules, the local authorisation bound to one host and
port, Phantom's own ports, the decision made on each resolved address
(DNS rebinding), no redirects and no environment proxies. Positive paths
use a loopback server; nothing else reaches a network.
"""

import asyncio
import socket

import httpx
import pytest

from app.agents.providers.transport import GuardedBackend, guarded_client
from app.core.agents.egress import EgressRule, check_address, check_url, classify
from app.core.exceptions import EgressRefusedError
from tests.provider_support import PROVIDERS


CLASSES = {
    '8.8.8.8':                     'public',
    '2606:4700:4700::1111':        'public',
    '127.0.0.1':                   'loopback',
    '127.8.9.10':                  'loopback',
    '::1':                         'loopback',
    '10.1.2.3':                    'private',
    '172.16.0.9':                  'private',
    '192.168.1.20':                'private',
    'fd12:3456::1':                'private',
    '169.254.169.254':             'metadata',
    'fd00:ec2::254':               'metadata',
    '100.100.100.200':             'metadata',
    '169.254.10.1':                'link_local',
    'fe80::1':                     'link_local',
    '100.64.0.1':                  'cgnat',
    '224.0.0.251':                 'multicast',
    'ff02::1':                     'multicast',
    '0.0.0.0':                     'unspecified',
    '::':                          'unspecified',
    '240.0.0.1':                   'reserved',
    '192.0.2.10':                  'reserved',
    '198.18.0.1':                  'reserved',
    '2001:db8::1':                 'reserved',
    '::ffff:127.0.0.1':            'loopback',
    '::ffff:169.254.169.254':      'metadata',
    '64:ff9b::a9fe:a9fe':          'metadata',
    '64:ff9b::808:808':            'public',
}

REMOTE = EgressRule('remote', refused_ports=frozenset({8000, 8080}))


def local(port: int, host: str = '127.0.0.1') -> EgressRule:
    """
    A local rule for one host and port.
    """

    return EgressRule('local', host, port, frozenset({8000, 8080}))


def refused(call, reason: str = None) -> dict:
    """
    The details of an `egress_refused` error.
    """

    with pytest.raises(EgressRefusedError) as raised:
        call()

    assert raised.value.code == 'egress_refused'

    if reason is not None:
        assert raised.value.details['reason'] == reason, raised.value.details

    return raised.value.details


def test_every_address_class():
    for address, kind in CLASSES.items():
        assert classify(address) == kind, address


def test_remote_needs_https_and_public_addresses():
    assert check_url('https://api.openai.com/v1', REMOTE).port == 443

    refused(lambda: check_url('http://api.openai.com/v1', REMOTE), 'scheme')
    refused(lambda: check_url('ftp://api.openai.com', REMOTE), 'scheme')
    refused(lambda: check_url('https://user:pw@api.openai.com', REMOTE), 'userinfo')

    for address, kind in CLASSES.items():
        if kind == 'public':
            assert check_address(address, 443, REMOTE) == 'public'
        else:
            refused(lambda address=address: check_address(address, 443, REMOTE))

    refused(lambda: check_url('https://169.254.169.254/latest/meta-data', REMOTE), 'metadata')
    refused(lambda: check_url('https://[::ffff:10.0.0.1]/v1', REMOTE), 'private')


def test_local_is_bound_to_the_authorised_host_and_port():
    rule = local(11434)

    assert check_url('http://127.0.0.1:11434/v1', rule).scheme == 'http'
    assert check_address('127.0.0.1', 11434, rule) == 'loopback'
    assert check_address('192.168.1.5', 11434, local(11434, 'gpu.lan')) == 'private'

    refused(lambda: check_url('http://127.0.0.1:11435/v1', rule), 'not_authorised')
    refused(lambda: check_url('http://localhost:11434/v1', rule), 'not_authorised')
    refused(lambda: check_address('8.8.8.8', 11434, local(11434, 'gpu.lan')), 'public')
    refused(lambda: check_address('100.64.0.1', 11434, local(11434, 'gpu.lan')), 'cgnat')

    for address in ('169.254.169.254', 'fe80::1', '0.0.0.0', '224.0.0.1'):
        refused(lambda address=address: check_address(address, 11434, local(11434, address)))


def test_phantom_ports_are_always_refused():
    refused(lambda: check_url('http://127.0.0.1:8080/v1', local(8080)), 'own_port')
    refused(lambda: check_address('10.0.0.2', 8000, local(8000, 'box.lan')), 'own_port')

    assert check_address('8.8.8.8', 8080, REMOTE) == 'public'


class Recorder:
    """
    A network backend that records connections instead of making them.
    """

    def __init__(self):
        self.connected = []

    async def connect_tcp(self, host, port, **options):
        self.connected.append((host, port))

        return 'stream'


def test_each_connection_checks_what_the_name_resolves_to_now():
    answers = [['93.184.216.34'], ['10.0.0.7']]

    async def rebinding(host, port):
        return answers.pop(0)

    backend = GuardedBackend(REMOTE, rebinding)
    backend.inner = Recorder()

    assert asyncio.run(backend.connect_tcp('models.example.test', 443)) == 'stream'
    assert backend.inner.connected == [('93.184.216.34', 443)]

    refused(lambda: asyncio.run(backend.connect_tcp('models.example.test', 443)), 'private')

    async def mixed(host, port):
        return ['93.184.216.34', '169.254.169.254']

    mixed_backend = GuardedBackend(REMOTE, mixed)
    mixed_backend.inner = Recorder()

    refused(lambda: asyncio.run(mixed_backend.connect_tcp('models.example.test', 443)), 'metadata')

    assert mixed_backend.inner.connected == []


def serve(answer: bytes):
    """
    A loopback server answering every request with fixed bytes.

    Returns:
        (start coroutine factory, port).
    """

    with socket.socket() as probe:
        probe.bind(('127.0.0.1', 0))
        port = probe.getsockname()[1]

    async def handle(reader, writer):
        await reader.readuntil(b'\r\n\r\n')
        writer.write(answer)
        await writer.drain()
        writer.close()

    return (lambda: asyncio.start_server(handle, '127.0.0.1', port)), port


def fetch(start, url: str, rule: EgressRule):
    """
    One GET through the guarded client against a loopback server.
    """

    async def run():
        server = await start()

        async with server:
            async with guarded_client(url, rule, 5.0) as client:
                return await client.get(url)

    return asyncio.run(run())


def test_local_requests_work_and_redirects_are_not_followed(monkeypatch):
    monkeypatch.setenv('HTTP_PROXY', 'http://127.0.0.1:9')
    monkeypatch.setenv('ALL_PROXY', 'http://127.0.0.1:9')

    start, port = serve(b'HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok')

    assert fetch(start, f'http://127.0.0.1:{port}/v1/models', local(port)).text == 'ok'

    redirect, other = serve(b'HTTP/1.1 302 Found\r\nLocation: http://169.254.169.254/\r\nContent-Length: 0\r\nConnection: close\r\n\r\n')
    response = fetch(redirect, f'http://127.0.0.1:{other}/v1/models', local(other))

    assert response.status_code == 302 and response.next_request is not None and str(response.url).startswith('http://127.0.0.1')

    refused(lambda: fetch(start, f'http://127.0.0.1:{port}/v1/models', local(port + 1)), 'not_authorised')
    refused(lambda: fetch(start, f'https://127.0.0.1:{port}/v1/models', REMOTE), 'loopback')


def test_configuring_refuses_unsafe_endpoints(client):
    base = {'kind': 'openai_compatible', 'display_name': 'X', 'model': 'm'}
    cases = [
        {'base_url': 'http://api.example.com/v1', 'mode': 'remote'},
        {'base_url': 'https://169.254.169.254/v1', 'mode': 'remote'},
        {'base_url': 'https://10.0.0.5/v1', 'mode': 'remote'},
        {'base_url': 'http://169.254.169.254/v1', 'mode': 'local', 'local_confirmed': True},
        {'base_url': 'http://8.8.8.8:11434/v1', 'mode': 'local', 'local_confirmed': True},
        {'base_url': 'http://127.0.0.1:8000/v1', 'mode': 'local', 'local_confirmed': True},
        {'base_url': 'http://localhost:8000/v1', 'mode': 'local', 'local_confirmed': True},
        {'base_url': 'http://127.0.0.1:11434/v1', 'mode': 'local'},
    ]

    for case in cases:
        response = client.post(PROVIDERS, json={**base, **case})

        assert response.status_code == 422, (case, response.text)

    unconfirmed = client.post(PROVIDERS, json={**base, **cases[-1]}).json()['error']

    assert unconfirmed['details']['field'] == 'local_confirmed' and unconfirmed['details']['port'] == 11434


def test_a_provider_test_reports_a_refused_resolution(client):
    created = client.post(PROVIDERS, json={'kind': 'openai', 'display_name': 'Cloud', 'base_url': 'https://models.example.test/v1', 'model': 'm'}).json()

    async def internal(host, port):
        return ['10.20.30.40']

    client.app.state.container.providers.state.resolve = internal

    result = client.post(f'{PROVIDERS}/{created["id"]}/test').json()

    assert result['ok'] is False and result['code'] == 'egress_refused'
    assert client.get(f'{PROVIDERS}/{created["id"]}').json()['last_test']['code'] == 'egress_refused'


def test_changing_a_local_port_needs_a_new_confirmation(client):
    created = client.post(PROVIDERS, json={'kind': 'lmstudio', 'display_name': 'LM', 'base_url': 'http://127.0.0.1:1234/v1', 'local_confirmed': True}).json()

    assert created['local_host'] == '127.0.0.1' and created['local_port'] == 1234

    moved = client.patch(f'{PROVIDERS}/{created["id"]}', json={'base_url': 'http://127.0.0.1:1235/v1'})

    assert moved.status_code == 422

    confirmed = client.patch(f'{PROVIDERS}/{created["id"]}', json={'base_url': 'http://127.0.0.1:1235/v1', 'local_confirmed': True})

    assert confirmed.json()['local_port'] == 1235

    same = client.patch(f'{PROVIDERS}/{created["id"]}', json={'base_url': 'http://127.0.0.1:1235/api/v1'})

    assert same.status_code == 200


def test_a_host_that_does_not_resolve_is_a_connection_error():
    """
    The resolver's own error is an OSError that no caller of an HTTP
    client expects.
    """

    async def missing(host: str, port: int) -> list:
        raise socket.gaierror(socket.EAI_NONAME, 'Name or service not known')

    async def ask() -> None:
        async with guarded_client('https://tracker.example.test', REMOTE, 5, missing) as http:
            await http.get('https://tracker.example.test/')

    with pytest.raises(httpx.ConnectError, match='did not resolve'):
        asyncio.run(ask())
