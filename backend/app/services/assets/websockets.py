"""
Find WebSockets (`docs/guides/assets.md`, "Find WebSockets").

Tries an upgrade handshake on a few common paths of each in-scope web
service in the inventory, at its port, and of each in-scope host
without one over HTTPS and plain HTTP, at most ten hosts a run
(`app/core/assets/websockets.py`). Each host is checked first: it must
be in scope, its address must not be in a network the scope excludes,
and the engagement rules (emergency stop, windows, budgets) must admit
one request per path. Paths that upgrade become `discovered` WebSocket
assets exposed by their host. Finding them is the user's; agents read
what was found.
"""

from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlsplit

from app.core.assets.drafts import Evidence
from app.core.assets.keys import host_draft, service_draft, websocket_draft
from app.core.assets.types import RelationKind, ReviewState, SourceKind
from app.core.assets.websockets import PATHS, handshake
from app.core.exceptions import PhantomError
from app.core.scope_patterns import join_port
from app.core.scope_resolve import resolved_refusal
from app.services.assets.access import current_actor
from app.services.assets.ports import address_of, in_scope_hosts
from app.services.assets.probe import web_services
from app.services.assets.records import Source
from app.services.assets.writer import AssetWriter


FALLBACK: List[Tuple[str, int]] = [('https', 443), ('http', 80)]


def endpoints(host: str, urls: List[str]) -> List[Tuple[str, int]]:
    """
    (scheme, port) of a host's web services, or the usual two.
    """

    found = []

    for url in urls:
        parts = urlsplit(url)

        if parts.scheme in ('http', 'https') and parts.port:
            found.append((parts.scheme, parts.port))

    return list(dict.fromkeys(found)) or list(FALLBACK)


def evidence_for(host: str, scheme: str, port: int, path: str, protocol: Optional[str]) -> Evidence:
    evidence = Evidence()
    origin = host_draft(host)

    if origin is None:
        return evidence

    origin = evidence.add(origin)
    service = evidence.add(service_draft(origin.key, port, scheme))
    evidence.link(origin, RelationKind.SERVES, service)
    socket = websocket_draft(scheme, origin.key, port, path.split('?', 1)[0])

    if protocol:
        socket.attributes['subprotocol'] = protocol

    evidence.link(origin, RelationKind.EXPOSES, evidence.add(socket))

    return evidence


async def find_websockets(facade: Any, vault: Any, engagement: Optional[Any], wanted: Optional[List[str]]) -> Dict[str, Any]:
    """
    Try the common paths of the vault's web services.

    Returns:
        {found: [{host, url, protocol}], skipped: [{host, reason}],
        tried, created}.
    """

    services = await web_services(facade.session, vault.id)
    found: List[Dict[str, Any]] = []
    skipped: List[Dict[str, str]] = []
    items = []
    tried = 0

    for host in await in_scope_hosts(facade.session, vault.id, wanted):
        if not vault.scope.covers_host(host):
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

        for scheme, port in endpoints(host, services.get(host, [])):
            if not vault.scope.covers_host(join_port(host, port)):
                skipped.append({'host': f'{host}:{port}', 'reason': 'outside the workspace scope'})
                continue

            if engagement is not None:
                try:
                    await engagement.authorize(vault, 'scan', host, len(PATHS))

                except PhantomError as error:
                    skipped.append({'host': f'{host}:{port}', 'reason': str(error)})
                    continue

            answered = False

            for path in PATHS:
                result = await handshake(address, port, scheme == 'https', host, path)
                tried += 1

                if result.status == 0:
                    break

                answered = True

                if result.upgraded:
                    ws = 'wss' if scheme == 'https' else 'ws'
                    found.append({'host': host, 'url': f'{ws}://{host}:{port}{path}', 'protocol': result.protocol})
                    items.append((Source(SourceKind.IMPORT, f'ws:{host}:{port}{path}', None, datetime.now(timezone.utc)), evidence_for(host, scheme, port, path, result.protocol)))

            if not answered:
                skipped.append({'host': f'{host}:{port}', 'reason': 'no answer'})

    created = 0

    if items:
        writer = AssetWriter(facade.session, vault.id, vault.scope, actor=current_actor(), review=ReviewState.DISCOVERED)
        stats = await writer.write(items)
        await facade.session.commit()
        created = len(stats.created_ids)

    return {'found': found, 'skipped': skipped, 'tried': tried, 'created': created}
