"""
How a TLS service is set up: its certificate, whether it is trusted, the
protocol versions it accepts, forward secrecy and whether it still
accepts a cipher with no encryption or no authentication of the other
side.

Handshakes only; nothing is sent after them. A version, or a weak
cipher, this machine cannot itself offer is unknown, never "not
accepted" — RC4 and (3)DES, for instance, are gone from most current
OpenSSL builds, so a check for them would read "not accepted" on
every service, proving nothing.
"""

import asyncio
import ipaddress
import socket
import ssl
import warnings

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec, rsa

from app.core.assets.certificates import Certificate, read
from app.core.recon.checks import Check


TIMEOUT = 6.0

HANDSHAKES = 8

VERSIONS = (('TLS 1.0', ssl.TLSVersion.TLSv1), ('TLS 1.1', ssl.TLSVersion.TLSv1_1), ('TLS 1.2', ssl.TLSVersion.TLSv1_2), ('TLS 1.3', ssl.TLSVersion.TLSv1_3))

WEAK_CIPHERS = (
    ('null', 'No encryption or no authentication of the other side', 'eNULL:aNULL:EXPORT:@SECLEVEL=0'),
)


@dataclass
class Tls:
    """
    One service's TLS.

    Attributes:
        trusted: Whether this machine's roots verify the chain; `why` says
            why not.
        versions: Whether each protocol version is accepted; None when it
            could not be tried.
        legacy_exchange: Whether a key exchange without forward secrecy is
            accepted.
        weak_ciphers: The cipher suite negotiated for each `WEAK_CIPHERS`
            group when offered alone, by its key; None when the service
            refused all of that group.
    """

    certificate:     Certificate
    addresses:       List[str] = field(default_factory=list)
    key:             str = ''
    weak_key:        bool = False
    trusted:         bool = False
    why:             Optional[str] = None
    versions:        Dict[str, Optional[bool]] = field(default_factory=dict)
    legacy_exchange: Optional[bool] = None
    weak_ciphers:    Dict[str, Optional[str]] = field(default_factory=dict)


def shake(address: str, port: int, name: Optional[str], context: ssl.SSLContext) -> bytes:
    with socket.create_connection((address, port), timeout=TIMEOUT) as raw, context.wrap_socket(raw, server_hostname=name) as secured:
        return secured.getpeercert(binary_form=True) or b''


def loose(version: Optional[ssl.TLSVersion] = None, ciphers: str = 'ALL:@SECLEVEL=0') -> ssl.SSLContext:
    """
    A context that accepts any certificate, optionally one version only.
    """

    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    context.set_ciphers(ciphers)

    if version is not None:
        with warnings.catch_warnings():
            warnings.simplefilter('ignore', DeprecationWarning)
            context.minimum_version = version
            context.maximum_version = version

    return context


def accepts(address: str, port: int, name: Optional[str], version: ssl.TLSVersion, ciphers: str = 'ALL:@SECLEVEL=0') -> Optional[bool]:
    """
    Whether a service completes a handshake. None when this machine cannot
    offer it, or the connection failed for another reason.
    """

    try:
        shake(address, port, name, loose(version, ciphers))

        return True

    except ssl.SSLError as error:
        return None if error.reason in ('NO_PROTOCOLS_AVAILABLE', 'NO_CIPHERS_AVAILABLE', 'NO_CIPHER_MATCH', 'UNSUPPORTED_PROTOCOL') else False

    except ConnectionResetError:
        return False

    except (OSError, ValueError):
        return None


def weak_cipher(address: str, port: int, name: Optional[str], ciphers: str) -> Optional[str]:
    """
    The cipher suite negotiated when only `ciphers` is offered, or None
    when the service refuses all of them or this machine cannot offer
    any.
    """

    try:
        with socket.create_connection((address, port), timeout=TIMEOUT) as raw, loose(ciphers=ciphers).wrap_socket(raw, server_hostname=name) as secured:
            negotiated = secured.cipher()

            return negotiated[0] if negotiated else None

    except (ssl.SSLError, ConnectionResetError, OSError, ValueError):
        return None


def inspect(address: str, port: int, name: Optional[str]) -> Optional[Tls]:
    """
    Everything about one service, or None when it speaks no TLS.
    """

    try:
        der = shake(address, port, name, loose())

    except (OSError, ValueError):
        return None

    if not der:
        return None

    parsed = x509.load_der_x509_certificate(der)
    found = Tls(certificate=read(der))
    public = parsed.public_key()

    if isinstance(public, rsa.RSAPublicKey):
        found.key, found.weak_key = f'RSA {public.key_size}', public.key_size < 2048
    elif isinstance(public, ec.EllipticCurvePublicKey):
        found.key, found.weak_key = f'EC {public.curve.name}', public.key_size < 224
    else:
        found.key = type(public).__name__.replace('PublicKey', '').strip('_')

    try:
        names = parsed.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        found.addresses = [str(item) for item in names.get_values_for_type(x509.IPAddress)]

    except x509.ExtensionNotFound:
        pass

    context = ssl.create_default_context()
    context.check_hostname = False

    try:
        shake(address, port, name, context)
        found.trusted = True

    except ssl.SSLCertVerificationError as error:
        found.why = error.verify_message

    except OSError as error:
        found.why = str(error)

    found.versions = {label: accepts(address, port, name, version) for label, version in VERSIONS}

    if found.versions['TLS 1.2']:
        found.legacy_exchange = accepts(address, port, name, ssl.TLSVersion.TLSv1_2, 'kRSA:@SECLEVEL=0')

    found.weak_ciphers = {key: weak_cipher(address, port, name, ciphers) for key, _label, ciphers in WEAK_CIPHERS}

    return found


def covers(tls: Tls, host: str) -> bool:
    """
    Whether the certificate names a host: exactly, or by a wildcard for
    one label.
    """

    try:
        return str(ipaddress.ip_address(host)) in tls.addresses

    except ValueError:
        parent = host.split('.', 1)[1] if '.' in host else ''

        return host in tls.certificate.names or bool(parent) and f'*.{parent}' in tls.certificate.names


def tls_record(tls: Tls, host: str, port: int) -> Dict[str, Any]:
    certificate = tls.certificate

    return {
        'host': host, 'port': port, 'subject': certificate.subject, 'issuer': certificate.issuer, 'not_before': certificate.not_before, 'not_after': certificate.not_after,
        'names': certificate.names, 'fingerprint': certificate.fingerprint, 'self_signed': certificate.self_signed, 'key': tls.key, 'trusted': tls.trusted, 'why': tls.why,
        'versions': tls.versions, 'forward_secrecy': None if tls.legacy_exchange is None else not tls.legacy_exchange,
    }


def tls_checks(tls: Tls, host: str, port: int, now: Optional[datetime] = None) -> List[Check]:
    """
    What is wrong with it; one certificate problem is said once, by its
    most telling cause.
    """

    url = f'https://{f"[{host}]" if ":" in host else host}{"" if port == 443 else f":{port}"}/'
    now = now or datetime.now(timezone.utc)
    expires = datetime.fromisoformat(tls.certificate.not_after)
    days = (expires - now).days
    checks: List[Check] = []

    def add(kind: str, title: str, state: str, text: str, severity: str, cwe: str, fix: str) -> None:
        checks.append(Check(f'tls.{kind}:{port}', title, state, text, severity, cwe, fix, url))

    if expires < now:
        add('expiry', 'The certificate has expired', 'bad', f'It ended on {expires.date()}.', 'medium', 'CWE-298', 'Renew it and automate the renewal.')
    elif days <= 14:
        add('expiry', f'The certificate ends in {days} days', 'warn', f'It ends on {expires.date()}.', 'info', 'CWE-298', 'Check that it renews by itself.')

    if tls.certificate.self_signed:
        add('trust', 'The certificate is self-signed', 'warn', 'Visitors cannot tell this service from someone in between.', 'low', 'CWE-295', 'Use a certificate from a trusted authority.')
    elif not tls.trusted and expires >= now:
        add('trust', 'The certificate is not trusted', 'warn', tls.why or 'The chain could not be verified.', 'low', 'CWE-295', 'Send the full chain, with the intermediate certificates, from a trusted authority.')

    if not covers(tls, host):
        add('name', 'The certificate is for another name', 'warn', f'It covers {", ".join([*tls.certificate.names, *tls.addresses][:5]) or "no name"}.', 'low', 'CWE-297', f'Use a certificate that names {host}.')

    old = [label for label in ('TLS 1.0', 'TLS 1.1') if tls.versions.get(label)]

    if old:
        add('versions', f'{" and ".join(old)} accepted', 'warn', 'These versions are retired and have known weaknesses.', 'low', 'CWE-327', 'Accept TLS 1.2 and 1.3 only.')

    if tls.weak_key:
        add('key', f'Weak key: {tls.key}', 'bad', 'The key is short enough to be attacked.', 'medium', 'CWE-326', 'Use RSA 2048 or more, or an elliptic curve key.')

    if tls.legacy_exchange:
        add('secrecy', 'Key exchange without forward secrecy accepted', 'warn', 'Recorded traffic can be read later by whoever gets the server key.', 'low', 'CWE-326', 'Offer ECDHE cipher suites only.')

    labels = {key: label for key, label, _ciphers in WEAK_CIPHERS}

    for key, cipher in tls.weak_ciphers.items():
        if cipher:
            add(f'cipher-{key}', f'Weak cipher accepted: {cipher}', 'bad', f'{labels[key]}.', 'medium', 'CWE-327', 'Remove it from the server\'s cipher list; offer AES-GCM or ChaCha20 suites with ECDHE instead.')

    return checks or [Check(f'tls.ok:{port}', f'TLS on port {port} is set up well', 'ok', f'{tls.certificate.issuer}, until {expires.date()}', url=url)]


async def inspect_async(address: str, port: int, name: Optional[str]) -> Optional[Tls]:
    return await asyncio.to_thread(inspect, address, port, name)
