"""
Collect certificates: the certificate an in-scope HTTPS service presents
becomes an asset with its issuer, validity and names; the names it covers
join the inventory; a service without TLS is reported.
"""

import datetime
import socket
import ssl
import threading

from pathlib import Path
from typing import Iterator, Tuple

import pytest

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from fastapi.testclient import TestClient


def self_signed(directory: Path) -> Tuple[Path, Path]:
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'app.example.test')])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
        .serial_number(x509.random_serial_number()).not_valid_before(now).not_valid_after(now + datetime.timedelta(days=30))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName('app.example.test'), x509.DNSName('admin.example.test'), x509.DNSName('*.cdn.example.test')]), critical=False)
        .sign(key, hashes.SHA256())
    )
    cert_path, key_path = directory / 'cert.pem', directory / 'key.pem'
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))

    return cert_path, key_path


@pytest.fixture
def tls_port(tmp_path: Path) -> Iterator[int]:
    cert, key = self_signed(tmp_path)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert, key)
    server = socket.socket()
    server.bind(('127.0.0.1', 0))
    server.listen(8)

    def serve() -> None:
        while True:
            try:
                connection, _ = server.accept()

            except OSError:
                return

            try:
                with context.wrap_socket(connection, server_side=True) as wrapped:
                    wrapped.recv(1)

            except (OSError, ssl.SSLError):
                pass

    threading.Thread(target=serve, daemon=True).start()

    yield server.getsockname()[1]

    server.close()


def nmap(port: int, name: str) -> str:
    return (
        '<nmaprun><host><status state="up"/><address addr="127.0.0.1" addrtype="ipv4"/>'
        f'<ports><port protocol="tcp" portid="{port}"><state state="open"/><service name="{name}"/></port></ports></host></nmaprun>'
    )


def test_certificates_join_the_inventory(client: TestClient, workspace: dict, tls_port: int) -> None:
    client.post('/api/v1/assets/import', json={'format': 'nmap', 'content': nmap(tls_port, 'https'), 'dry_run': False})

    result = client.post('/api/v1/assets/certificates', json={})

    assert result.status_code == 200, result.text

    body = result.json()

    assert len(body['certificates']) == 1
    assert body['certificates'][0]['subject'] == 'app.example.test'
    assert 'admin.example.test' in body['certificates'][0]['names']
    assert body['created'] >= 3

    certificates = client.get('/api/v1/assets', params={'type': 'certificate'}).json()['items']

    assert len(certificates) == 1 and len(certificates[0]['key'] if 'key' in certificates[0] else certificates[0]['value']) > 0

    hosts = {item['value'] for item in client.get('/api/v1/assets', params={'limit': 100}).json()['items']}

    assert 'admin.example.test' in hosts and 'cdn.example.test' in hosts


def test_plain_service_is_reported(client: TestClient, workspace: dict) -> None:
    plain = socket.socket()
    plain.bind(('127.0.0.1', 0))
    plain.listen(4)
    port = plain.getsockname()[1]

    try:
        client.post('/api/v1/assets/import', json={'format': 'nmap', 'content': nmap(port, 'https'), 'dry_run': False})
        body = client.post('/api/v1/assets/certificates', json={}).json()

    finally:
        plain.close()

    assert body['certificates'] == []
    assert any('no TLS handshake' in item['reason'] for item in body['skipped'])
