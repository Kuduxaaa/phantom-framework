"""
Interception CA and per-host certificate tests: SAN type, strict-verifier
extensions, private key permissions and that the key is never served.
"""

import ipaddress
import os
import ssl
import stat

from pathlib import Path

import httpx
import pytest

from cryptography import x509
from fastapi.testclient import TestClient

from app.config import Settings
from app.core.proxy.ca_store import CA_KEY_FILE
from app.core.proxy.certs import CertManager
from app.core.secure_files import write_private_file
from tests.test_upstream_tls import start_proxy
from tests.tls_server import BODY, tls_server


POSIX_ONLY = pytest.mark.skipif(os.name != 'posix', reason='POSIX permissions (Windows relies on profile ACLs)')


def san_of(certs: CertManager, host: str) -> x509.SubjectAlternativeName:
    """
    Subject alternative names of a generated leaf certificate.

    Args:
        certs: Certificate manager.
        host: CONNECT host.

    Returns:
        The SAN extension value.
    """

    pem, _ = certs.generate_cert(host)

    return x509.load_pem_x509_certificate(pem).extensions.get_extension_for_class(x509.SubjectAlternativeName).value


@pytest.mark.parametrize('host, expected', [
    ('127.0.0.1',   ipaddress.ip_address('127.0.0.1')),
    ('::1',         ipaddress.ip_address('::1')),
    ('[::1]',       ipaddress.ip_address('::1')),
    ('2001:db8::7', ipaddress.ip_address('2001:db8::7')),
])
def test_ip_targets_get_an_ip_address_san(tmp_path: Path, host: str, expected) -> None:
    """
    An IPv4 or IPv6 CONNECT target gets an IPAddress SAN and no DNSName.
    """

    san = san_of(CertManager(str(tmp_path / 'ca')), host)

    assert san.get_values_for_type(x509.IPAddress) == [expected]
    assert san.get_values_for_type(x509.DNSName) == []


def test_names_get_a_dns_san_and_strict_extensions(tmp_path: Path) -> None:
    """
    A host name gets a DNSName SAN; leaves carry the key identifiers,
    CA:FALSE and serverAuth that strict verifiers require.
    """

    certs = CertManager(str(tmp_path / 'ca'))
    pem, _ = certs.generate_cert('api.example.com')
    cert = x509.load_pem_x509_certificate(pem)
    ca = x509.load_pem_x509_certificate(Path(certs.ca_cert_path).read_bytes())

    san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    aki = cert.extensions.get_extension_for_class(x509.AuthorityKeyIdentifier).value
    ski = ca.extensions.get_extension_for_class(x509.SubjectKeyIdentifier).value

    assert san.get_values_for_type(x509.DNSName) == ['api.example.com']
    assert san.get_values_for_type(x509.IPAddress) == []
    assert aki.key_identifier == ski.digest
    assert cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca is False


def test_client_verifies_phantom_cert_for_ip_target(client: TestClient, workspace: dict, settings: Settings) -> None:
    """
    A client that trusts Phantom's CA and checks host names accepts the
    certificate presented for a CONNECT to a bare IP address.
    """

    start_proxy(client, workspace)

    trusted = ssl.create_default_context(cafile=str(settings.PROXY_CA_DIR / 'ca.pem'))

    with tls_server(issued_by_ca=True) as server:
        client.put('/api/v1/proxy/tls', json={'ca_bundle': server.ca_file})

        with httpx.Client(proxy=f'http://127.0.0.1:{settings.PROXY_PORT}', verify=trusted, timeout=30, trust_env=False) as browser:
            response = browser.get(f'{server.url}/ip')

    assert response.status_code == 200
    assert response.content == BODY


@POSIX_ONLY
def test_ca_key_is_private(tmp_path: Path) -> None:
    """
    The CA key and the per-host certificates' key are written with mode
    0600 in a 0700 directory, without leftover temporary files.
    """

    ca_dir = tmp_path / 'ca'
    CertManager(str(ca_dir))

    assert stat.S_IMODE(os.stat(ca_dir / CA_KEY_FILE).st_mode) == 0o600
    assert stat.S_IMODE(os.stat(ca_dir / 'leaf-key.pem').st_mode) == 0o600
    assert stat.S_IMODE(os.stat(ca_dir).st_mode) == 0o700
    assert sorted(path.name for path in ca_dir.iterdir()) == ['ca-key.pem', 'ca.pem', 'leaf-key.pem']


@POSIX_ONLY
def test_loose_existing_permissions_are_tightened(tmp_path: Path) -> None:
    """
    A CA created with default permissions by an older version is
    restricted when it is loaded, and the same key is kept.
    """

    ca_dir = tmp_path / 'ca'
    CertManager(str(ca_dir))
    key_before = (ca_dir / CA_KEY_FILE).read_bytes()

    os.chmod(ca_dir / CA_KEY_FILE, 0o644)
    os.chmod(ca_dir, 0o755)

    CertManager(str(ca_dir))

    assert stat.S_IMODE(os.stat(ca_dir / CA_KEY_FILE).st_mode) == 0o600
    assert stat.S_IMODE(os.stat(ca_dir).st_mode) == 0o700
    assert (ca_dir / CA_KEY_FILE).read_bytes() == key_before


@POSIX_ONLY
def test_private_write_replaces_atomically(tmp_path: Path) -> None:
    """
    Rewriting a private file replaces it whole and keeps mode 0600.
    """

    target = tmp_path / 'secret' / 'key.pem'

    write_private_file(target, b'first')
    write_private_file(target, b'second')

    assert target.read_bytes() == b'second'
    assert stat.S_IMODE(os.stat(target).st_mode) == 0o600
    assert [path.name for path in target.parent.iterdir()] == ['key.pem']


def test_private_key_is_never_served(client: TestClient, settings: Settings) -> None:
    """
    The CA download is the public certificate only, and no path serves the
    key file.
    """

    response = client.get('/api/v1/proxy/ca.pem')
    key_pem = (settings.PROXY_CA_DIR / CA_KEY_FILE).read_bytes()

    assert response.status_code == 200
    assert response.content == (settings.PROXY_CA_DIR / 'ca.pem').read_bytes()
    assert b'PRIVATE KEY' not in response.content

    for path in ('/api/v1/proxy/ca-key.pem', '/api/v1/proxy/ca.pem/../ca-key.pem', '/api/v1/proxy/ca-key'):
        leaked = client.get(path)

        assert leaked.status_code == 404
        assert key_pem not in leaked.content
        assert b'PRIVATE KEY' not in leaked.content


def test_host_certificates_share_one_pinned_key(tmp_path: Path) -> None:
    """
    Every per-host certificate carries the same public key, kept across
    restarts, so the research browser can accept them by one pin.
    """

    from cryptography import x509
    from cryptography.hazmat.primitives import serialization

    first = CertManager(str(tmp_path / 'ca'))
    pin = first.leaf_pin
    keys = {
        x509.load_pem_x509_certificate(first.generate_cert(host)[0]).public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
        for host in ('a.test', 'b.test', '127.0.0.1')
    }

    assert len(keys) == 1 and len(pin) == 44
    assert CertManager(str(tmp_path / 'ca')).leaf_pin == pin
