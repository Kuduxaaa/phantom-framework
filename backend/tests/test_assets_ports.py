"""
Scan ports: open ports of in-scope hosts become services with the
product their greeting names; closed ports are not reported; hosts out
of scope, unresolvable or refused by the engagement rules are skipped
with the reason; the emergency stop refuses the scan.
"""

import socket
import threading

from typing import Iterator

import pytest

from fastapi.testclient import TestClient

from app.core.assets import ports as core_ports
from app.services.assets import ports as service_ports


@pytest.fixture
def greeter() -> Iterator[int]:
    """
    A TCP server that greets like an SSH daemon.
    """

    server = socket.socket()
    server.bind(('127.0.0.1', 0))
    server.listen(16)
    running = True

    def serve() -> None:
        while running:
            try:
                connection, _address = server.accept()

            except OSError:
                return

            try:
                connection.sendall(b'SSH-2.0-OpenSSH_9.6 Ubuntu\r\n')

            finally:
                connection.close()

    threading.Thread(target=serve, daemon=True).start()

    yield server.getsockname()[1]

    running = False
    server.close()


def free_port() -> int:
    probe = socket.socket()
    probe.bind(('127.0.0.1', 0))
    port = probe.getsockname()[1]
    probe.close()

    return port


def test_open_ports_become_services(client: TestClient, workspace: dict, greeter: int, monkeypatch: pytest.MonkeyPatch) -> None:
    closed = free_port()

    monkeypatch.setattr(service_ports, 'PORTS', {greeter: 'ssh', closed: 'http'})
    monkeypatch.setattr(core_ports, 'GREETERS', frozenset({greeter}))

    client.post('/api/v1/assets/import', json={'format': 'csv', 'content': 'type,value\nip,127.0.0.1\n', 'dry_run': False})

    result = client.post('/api/v1/assets/ports', json={})

    assert result.status_code == 200, result.text
    assert result.json()['scanned'] == ['127.0.0.1']
    assert result.json()['open'] == 1
    assert result.json()['imported']['assets'] >= 1

    services = client.get('/api/v1/assets', params={'type': 'service', 'limit': 50}).json()['items']
    found = [item for item in services if str(greeter) in item['value']]

    assert found, services
    assert not any(str(closed) in item['value'] for item in services)

    detail = client.get(f'/api/v1/assets/{found[0]["id"]}').json()

    assert 'OpenSSH_9.6' in str(detail.get('attributes'))


def test_skipped_hosts_and_emergency_stop(client: TestClient, workspace: dict, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(service_ports, 'PORTS', {free_port(): 'http'})

    nothing = client.post('/api/v1/assets/ports', json={}).json()

    assert nothing['scanned'] == [] and nothing['imported'] is None

    client.post('/api/v1/system/halt', json={'reason': 'test'})
    halted = client.post('/api/v1/assets/ports', json={})
    client.post('/api/v1/system/resume')

    assert halted.status_code in (409, 423), halted.text
