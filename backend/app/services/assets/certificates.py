"""
Collect certificates (`docs/guides/assets.md`, "Collect certificates").

Reads the certificate of each in-scope HTTPS service of the inventory at
its port, and of each in-scope host without one at 443, at most
MAX_TARGETS a run (`app/core/assets/certificates.py`). Every handshake is
checked first: the host must be in scope, its address must not be in a
network the scope excludes, and the engagement rules (emergency stop,
windows, budgets) must admit one request. Certificates, the services
presenting them and the names they cover are written as `discovered`
assets. Collecting is the user's; agents read the certificates.
"""

from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

from app.core.assets.certificates import Certificate, certificate_evidence, fetch
from app.core.assets.types import ReviewState, SourceKind
from app.core.exceptions import PhantomError
from app.core.scope_patterns import join_port
from app.core.scope_resolve import resolved_refusal
from app.services.assets.access import current_actor
from app.services.assets.ports import address_of, in_scope_hosts
from app.services.assets.probe import web_services
from app.services.assets.records import Source
from app.services.assets.writer import AssetWriter


MAX_TARGETS = 20


async def collect(facade: Any, vault: Any, engagement: Optional[Any], wanted: Optional[List[str]]) -> Dict[str, Any]:
    """
    Read the certificates of the vault's HTTPS services.

    Returns:
        {certificates: [{host, port, subject, issuer, not_after, names}],
        skipped: [{host, reason}], created}.
    """

    services = await web_services(facade.session, vault.id)
    targets: List[Tuple[str, int]] = []

    for host in await in_scope_hosts(facade.session, vault.id, wanted):
        ports = [int(url.rsplit(':', 1)[1].rstrip('/')) for url in services.get(host, []) if url.startswith('https://')]
        targets.extend((host, port) for port in (ports or [443]))

    found: List[Dict[str, Any]] = []
    skipped: List[Dict[str, str]] = []
    items = []

    for host, port in targets[:MAX_TARGETS]:
        if not vault.scope.covers_host(join_port(host, port)):
            skipped.append({'host': host, 'reason': 'outside the workspace scope'})
            continue

        address = await address_of(host)

        if address is None:
            skipped.append({'host': host, 'reason': 'does not resolve'})
            continue

        refused = await resolved_refusal(vault.scope, address)

        if refused:
            skipped.append({'host': host, 'reason': refused})
            continue

        if engagement is not None:
            try:
                await engagement.authorize(vault, 'scan', host, 1)

            except PhantomError as error:
                skipped.append({'host': host, 'reason': str(error)})
                continue

        certificate: Optional[Certificate] = await fetch(address, port, None if address == host else host)

        if certificate is None:
            skipped.append({'host': f'{host}:{port}', 'reason': 'no TLS handshake'})
            continue

        found.append({'host': host, 'port': port, 'subject': certificate.subject, 'issuer': certificate.issuer, 'not_after': certificate.not_after, 'names': certificate.names})
        items.append((Source(SourceKind.IMPORT, f'tls:{host}:{port}:{certificate.fingerprint[:16]}', None, datetime.now(timezone.utc)), certificate_evidence(host, port, certificate)))

    created = 0

    if items:
        writer = AssetWriter(facade.session, vault.id, vault.scope, actor=current_actor(), review=ReviewState.DISCOVERED)
        stats = await writer.write(items)
        await facade.session.commit()
        created = len(stats.created_ids)

    return {'certificates': found, 'skipped': skipped, 'created': created}
