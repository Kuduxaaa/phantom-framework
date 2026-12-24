"""
Proxy tools: listener control, settings and the CA certificate.

The proxy is the one embedded in the backend; starting it here starts it
for the interface too, and captured flows appear in both (see
`app.mcp.tools.flows` for the history tools).
"""

from pathlib import Path
from typing import Annotated, Any, Dict

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from pydantic import Field

from app.core.agents.permissions import Action, Resource
from app.mcp.toolkit import Toolkit
from app.schemas.proxy import ProxyListenSettings, ProxyListenUpdate, ProxyStatus


def certificate_info(path: str, download_url: str, include_pem: bool) -> Dict[str, Any]:
    """
    Describe the interception CA certificate (never its key).

    Args:
        path: PEM file of the CA certificate.
        download_url: API path serving the certificate.
        include_pem: Include the PEM text.

    Returns:
        Subject, validity, fingerprint and optionally the PEM.
    """

    pem = Path(path).read_bytes()
    certificate = x509.load_pem_x509_certificate(pem)

    info: Dict[str, Any] = {
        'download_url':       download_url,
        'subject':            certificate.subject.rfc4514_string(),
        'issuer':             certificate.issuer.rfc4514_string(),
        'serial_number':      format(certificate.serial_number, 'x'),
        'not_before':         certificate.not_valid_before_utc.isoformat(),
        'not_after':          certificate.not_valid_after_utc.isoformat(),
        'sha256_fingerprint': certificate.fingerprint(hashes.SHA256()).hex(':').upper(),
    }

    if include_pem:
        info['pem'] = pem.decode('ascii')

    return info


def register(toolkit: Toolkit) -> None:
    """
    Register the proxy listener tools.

    Args:
        toolkit: Tool registry bound to the runtime.
    """

    runtime = toolkit.container.proxy

    @toolkit.tool('proxy_status', requires=(Resource.VAULT_META, Action.READ), vault='none', read_only=True)
    async def proxy_status() -> ProxyStatus:
        """
        Current state of the intercepting proxy.

        Returns:
            {running, host, port (what a browser should use), bind_host,
            bind_port, vault_id (capture vault), ca_cert_url, error,
            intercepting, held}.
        """

        return runtime.status()

    @toolkit.tool('proxy_start', requires=(Resource.TESTING, Action.EXECUTE), idempotent=True)
    async def proxy_start(vault_id: Annotated[int, Field(description='Workspace that receives captured traffic.')]) -> ProxyStatus:
        """
        Start the proxy listener capturing into a vault (or switch the vault if it already runs).

        Traffic is captured for every host; flows are flagged in_scope by the
        vault scope. Fails with "unavailable" when the port cannot be bound.

        Returns:
            New proxy status.
        """

        return await runtime.start(vault_id)

    @toolkit.tool('proxy_stop', requires=(Resource.TESTING, Action.EXECUTE), vault='proxy', idempotent=True)
    async def proxy_stop() -> ProxyStatus:
        """
        Stop the proxy listener. History is kept; held intercept messages are forwarded unchanged.

        Returns:
            New proxy status.
        """

        return await runtime.stop()

    @toolkit.tool('proxy_set_vault', requires=(Resource.TESTING, Action.EXECUTE), idempotent=True)
    async def proxy_set_vault(vault_id: Annotated[int, Field(description='Workspace that receives future captured traffic.')]) -> ProxyStatus:
        """
        Route future captured traffic to another vault (the active capture vault).

        Returns:
            New proxy status.
        """

        return await runtime.set_vault(vault_id)

    @toolkit.tool('proxy_settings_get', requires=(Resource.VAULT_META, Action.READ), vault='none', read_only=True)
    async def proxy_settings_get() -> ProxyListenSettings:
        """
        Listener address and the local interfaces it may bind to.

        Returns:
            {host, port, configurable, exposed, interfaces [{address, label}],
            advertise_host, advertise_port}.
        """

        return runtime.listen_settings()

    @toolkit.tool('proxy_settings_update', requires=(Resource.TESTING, Action.UPDATE), vault='all', idempotent=True)
    async def proxy_settings_update(
        host: Annotated[str, Field(description='One of the interface addresses from proxy_settings_get, e.g. "127.0.0.1".')],
        port: Annotated[int, Field(ge=1, le=65535, description='TCP port.')],
    ) -> ProxyListenSettings:
        """
        Change the listener address; a running proxy moves to it at once.

        Binding to 0.0.0.0 or a LAN address exposes the MITM proxy to other
        machines (`exposed` in the result); only do that when the user asks.
        Fails with "invalid_state" when the deployment fixes the address.

        Returns:
            New listener settings.
        """

        payload = ProxyListenUpdate.model_validate({'host': host, 'port': port})

        return await runtime.configure(payload.host, payload.port)

    @toolkit.tool('proxy_ca_certificate', requires=(Resource.VAULT_META, Action.READ), vault='none', read_only=True)
    async def proxy_ca_certificate(
        include_pem: Annotated[bool, Field(description='Include the PEM text of the certificate.')] = False,
    ) -> Dict[str, Any]:
        """
        The interception CA certificate that clients must trust to have HTTPS inspected.

        Only the public certificate is returned, never the private key.

        Returns:
            {download_url, subject, issuer, serial_number, not_before,
            not_after, sha256_fingerprint, pem?}.
        """

        return certificate_info(runtime.certs.ca_cert_path, runtime.status().ca_cert_url, include_pem)
