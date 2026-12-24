"""
Per-host certificates and TLS contexts for MITM interception.

On first run a root CA is generated in `~/.ph-proxy/` (see `ca_store`). The
user installs `ca.pem` in their browser or system trust store to avoid
certificate warnings. A certificate is generated per CONNECT host on the
fly and cached as a server SSL context.

The certificate's subject alternative name matches what the client checks:
an IPAddress entry when the CONNECT target is an IPv4 or IPv6 literal (a
DNSName holding an address is rejected by browsers), a DNSName otherwise.
Leaf certificates also carry the extensions strict verifiers require
(OpenSSL 3 with `VERIFY_X509_STRICT`, the default for Python 3.13+
clients): authority and subject key identifiers, `CA:FALSE`, key usage
and the serverAuth extended key usage.
"""

import datetime
import ipaddress
import logging
import os
import ssl
import tempfile

from typing import Dict, Tuple

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from app.core.proxy.ca_store import CA_CERT_FILE, CA_DIR, CA_KEY_FILE, CaInfo, ca_info, generate_ca, load_or_create_ca, load_or_create_leaf_key, spki_pin, write_ca


logger = logging.getLogger('ph-proxy.certs')

LEAF_VALIDITY_DAYS = 365

CLOCK_SKEW = datetime.timedelta(days=1)
"""
Certificates start a day early, so a client whose clock is behind (a
phone, a VM, WSL) does not refuse a certificate issued a moment ago.
"""


def subject_alternative_name(hostname: str) -> x509.GeneralName:
    """
    SAN entry for a CONNECT host.

    Args:
        hostname: Host name or IP literal (brackets allowed for IPv6).

    Returns:
        IPAddress for IP literals, DNSName otherwise.
    """

    value = hostname.strip('[]')

    try:
        return x509.IPAddress(ipaddress.ip_address(value))

    except ValueError:
        return x509.DNSName(value)


class CertManager:
    """
    Manages the PhProxy CA and generates per-host certificates on the fly
    for MITM TLS interception.
    """

    def __init__(self, ca_dir: str = CA_DIR) -> None:
        self._ca_dir = ca_dir

        self._ca_cert_path = os.path.join(ca_dir, CA_CERT_FILE)
        self._ca_key_path  = os.path.join(ca_dir, CA_KEY_FILE)

        self._ctx_cache: Dict[str, ssl.SSLContext] = {}

        self._ca_key, self._ca_cert = load_or_create_ca(ca_dir)
        self._leaf_key = load_or_create_leaf_key(ca_dir)

    def info(self) -> CaInfo:
        """
        Fingerprint, validity and renewal advice of the current CA.
        """

        return ca_info(self._ca_cert)

    def regenerate(self) -> CaInfo:
        """
        Replace the CA with a new one.

        Certificates for sites are signed by the new CA from the next
        connection on; browsers must trust the new certificate, and the
        old one should be removed from their stores.

        Returns:
            The new CA's information.
        """

        key, cert = generate_ca()
        write_ca(self._ca_dir, key, cert)

        self._ca_key, self._ca_cert = key, cert
        self._ctx_cache.clear()

        return self.info()

    @property
    def leaf_pin(self) -> str:
        """
        SPKI pin of the key every per-host certificate uses.
        """

        return spki_pin(self._leaf_key)

    @property
    def ca_cert_path(self) -> str:
        """
        Path of the public CA certificate, the only file that is served.

        Returns:
            Absolute or configured path of `ca.pem`.
        """

        return self._ca_cert_path

    def get_context(self, hostname: str, http2: bool = False) -> ssl.SSLContext:
        """
        Server SSL context with a certificate for a host, signed by the CA.

        Args:
            hostname: CONNECT host.
            http2: Offer HTTP/2 to the client as well as HTTP/1.1, for a
                tunnel whose server speaks HTTP/2.

        Returns:
            Cached context (TLS 1.2 minimum).
        """

        key = f'{hostname}|h2' if http2 else hostname

        if key not in self._ctx_cache:
            self._ctx_cache[key] = self._build_context(hostname, http2)

        return self._ctx_cache[key]

    def _build_context(self, hostname: str, http2: bool = False) -> ssl.SSLContext:
        """
        Build a server context for a host.

        `load_cert_chain` only reads files, so the leaf certificate and key
        pass through private temporary files that are removed at once.

        Args:
            hostname: CONNECT host.
            http2: Offer HTTP/2 as well as HTTP/1.1 by ALPN.

        Returns:
            New server context.
        """

        cert_pem, key_pem = self.generate_cert(hostname)

        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.set_alpn_protocols(['h2', 'http/1.1'] if http2 else ['http/1.1'])

        cert_file = tempfile.NamedTemporaryFile(delete=False, suffix='.pem')
        key_file  = tempfile.NamedTemporaryFile(delete=False, suffix='.pem')

        try:
            cert_file.write(cert_pem)
            cert_file.close()
            key_file.write(key_pem)
            key_file.close()
            ctx.load_cert_chain(cert_file.name, key_file.name)

        finally:
            os.unlink(cert_file.name)
            os.unlink(key_file.name)

        return ctx

    def generate_cert(self, hostname: str) -> Tuple[bytes, bytes]:
        """
        Generate a leaf certificate for a host.

        Args:
            hostname: Host name or IP literal.

        Returns:
            PEM certificate and PEM private key.
        """

        key = self._leaf_key

        now = datetime.datetime.now(datetime.timezone.utc)
        common_name = hostname.strip('[]')

        usage = x509.KeyUsage(
            digital_signature  = True,
            key_encipherment   = True,
            content_commitment = False,
            data_encipherment  = False,
            key_agreement      = False,
            key_cert_sign      = False,
            crl_sign           = False,
            encipher_only      = False,
            decipher_only      = False,
        )

        cert = (
            x509.CertificateBuilder()
            .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)]))
            .issuer_name(self._ca_cert.subject)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - CLOCK_SKEW)
            .not_valid_after(now + datetime.timedelta(days=LEAF_VALIDITY_DAYS))
            .add_extension(x509.SubjectAlternativeName([subject_alternative_name(hostname)]), critical=False)
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(usage, critical=True)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
            .add_extension(
                x509.AuthorityKeyIdentifier.from_issuer_public_key(self._ca_key.public_key()),
                critical = False,
            )
            .sign(self._ca_key, hashes.SHA256())
        )

        cert_pem = cert.public_bytes(serialization.Encoding.PEM)

        key_pem = key.private_bytes(
            encoding             = serialization.Encoding.PEM,
            format               = serialization.PrivateFormat.TraditionalOpenSSL,
            encryption_algorithm = serialization.NoEncryption(),
        )

        return cert_pem, key_pem
