"""
Scan ports of a vault's hosts (`docs/guides/assets.md`, "Scan ports").

Takes the vault's in-scope hosts (domains, subdomains and addresses in
the inventory, or those asked for), at most MAX_HOSTS a run, and for each
one: checks the scope, resolves a name to its first address, refuses an
address in a network the scope excludes, asks the engagement rules
(emergency stop, windows, budgets; one request per port), then runs the
connect scan (`app/core/assets/ports.py`). Open ports are imported as
nmap results: services linked to their host, the product a greeting
named. Hosts that were refused or did not resolve are reported with the
reason. Scanning is the user's: agents read the services it found.
"""

import asyncio
import ipaddress

from dataclasses import dataclass, field
from typing import Any, List, Optional, Tuple

from sqlalchemy import select

from app.core.assets.ports import PORTS, HostPorts, nmap_xml, scan
from app.core.assets.types import AssetType
from app.core.exceptions import PhantomError
from app.core.scope_patterns import join_port
from app.core.scope_resolve import resolved_refusal
from app.models.research_asset import ResearchAsset
from app.schemas.assets import ImportRequest, ImportResult
from app.services.assets.resolve import lookup


MAX_HOSTS = 10


@dataclass
class PortScan:
    """
    What a run found.

    Attributes:
        scanned: Hosts scanned.
        open: Open ports found, over all hosts.
        skipped: (host, reason) of hosts not scanned.
        hosts: The per-host results.
    """

    scanned: List[str] = field(default_factory=list)
    open:    int = 0
    skipped: List[Tuple[str, str]] = field(default_factory=list)
    hosts:   List[HostPorts] = field(default_factory=list)


async def in_scope_hosts(session: Any, vault_id: int, wanted: Optional[List[str]]) -> List[str]:
    """
    The vault's in-scope hosts to scan, those asked for or all.
    """

    rows = await session.execute(
        select(ResearchAsset.value)
        .where(ResearchAsset.vault_id == vault_id)
        .where(ResearchAsset.asset_type.in_([AssetType.DOMAIN.value, AssetType.SUBDOMAIN.value, AssetType.IP.value]))
        .where(ResearchAsset.scope == 'in')
    )
    hosts = sorted({str(value).strip('.').lower() for (value,) in rows.all() if value and not str(value).startswith('*')})

    if wanted is not None:
        allowed = set(hosts)
        hosts = [name for name in dict.fromkeys(item.strip('.').lower() for item in wanted) if name in allowed]

    return hosts[:MAX_HOSTS]


async def address_of(name: str) -> Optional[str]:
    """
    The address to connect to: the name itself when it is one, else its
    first IPv4 (or IPv6) address.
    """

    try:
        return str(ipaddress.ip_address(name))

    except ValueError:
        pass

    _canonical, addresses = await asyncio.to_thread(lookup, name)
    v4 = [item for item in addresses if ':' not in item]

    return (v4 or addresses or [None])[0]


async def scan_vault(facade: Any, vault: Any, engagement: Optional[Any], wanted: Optional[List[str]]) -> Tuple[PortScan, Optional[ImportResult]]:
    """
    Scan the vault's hosts and import what is open.
    """

    result = PortScan()

    for name in await in_scope_hosts(facade.session, vault.id, wanted):
        ports = [port for port in PORTS if vault.scope.covers_host(join_port(name, port))]

        if not ports:
            result.skipped.append((name, 'none of the ports checked is in the vault scope' if vault.scope.covers_host(name) else 'outside the vault scope'))
            continue

        address = await address_of(name)

        if address is None:
            result.skipped.append((name, 'does not resolve'))
            continue

        refused = await resolved_refusal(vault.scope, address)

        if refused:
            result.skipped.append((name, refused))
            continue

        if engagement is not None:
            try:
                await engagement.authorize(vault, 'scan', name, len(ports))

            except PhantomError as error:
                result.skipped.append((name, str(error)))
                continue

        found = await scan(address, None if address == name else name, ports)
        result.scanned.append(name)
        result.open += len(found.open)
        result.hosts.append(found)

    hits = [item for item in result.hosts if item.open]

    if not hits:
        return result, None

    imported = await facade.imports.run(vault.id, ImportRequest(format='nmap', content=nmap_xml(hits), dry_run=False, review='discovered'))

    return result, imported
