"""
The hosts a vault's own work may touch by itself.

While the scope is on, that is the scope. Off, the user may test any host
they name, but nothing should be sent anywhere merely because it showed
up in captured traffic: work Phantom starts from what it recorded (asset
checks, a session account's credentials) keeps to the vault's targets,
their subdomains, and what the user picked.
"""

import ipaddress

from typing import Iterable, List, Optional, Set

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.scope import ScopePolicy
from app.models import Target, Vault
from app.models.research_asset import ResearchAsset


def around(hosts: Iterable[str]) -> ScopePolicy:
    """
    A policy allowing hosts and every name below them; an address, a
    range or a wildcard allows only itself.
    """

    include: List[str] = []

    for host in dict.fromkeys(host.lower() for host in hosts if host):
        include.append(host)

        try:
            ipaddress.ip_network(host.strip('[]'), strict=False)

        except ValueError:
            if not host.startswith('*'):
                include.append(f'*.{host}')

    return ScopePolicy(include=tuple(include))


def scan_policy(scope: ScopePolicy, host: str) -> ScopePolicy:
    """
    Where a scan of a host may send: the scope while it is on, else the
    host, the names below it, and the same name with or without `www.`,
    so a link or a redirect cannot take the scan to another site.
    """

    if scope.enabled:
        return scope

    name = host.lower()

    return around([name, name.removeprefix('www.')] if name.startswith('www.') else [name])


async def own_policy(session: AsyncSession, vault: Vault, named: Iterable[str] = ()) -> ScopePolicy:
    """
    The scope while it is on, else the vault's targets and the hosts the
    user `named` themselves.
    """

    if vault.scope_enabled:
        return vault.scope

    return around((await session.execute(select(Target.identifier).where(Target.vault_id == vault.id))).scalars().all() + sorted(named))


async def reachable(session: AsyncSession, vault_id: int, types: Iterable[str], wanted: Optional[List[str]]) -> List[str]:
    """
    Names of the vault's assets of these types that a check may ask:
    those wanted, or all of them, in name order. With the scope off, a
    wanted name is the user's choice and is kept.
    """

    vault = await session.get(Vault, vault_id)
    query = select(ResearchAsset.value).where(ResearchAsset.vault_id == vault_id, ResearchAsset.asset_type.in_(list(types)))

    if vault.scope_enabled:
        query = query.where(ResearchAsset.scope == 'in')

    names: Set[str] = {str(value).strip('.').lower() for value in (await session.execute(query)).scalars().all() if value and not str(value).startswith('*')}

    if wanted is not None:
        return [name for name in dict.fromkeys(item.strip('.').lower() for item in wanted) if name in names]

    if not vault.scope_enabled:
        own = await own_policy(session, vault)
        names = {name for name in names if own.covers_host(f'[{name}]' if ':' in name else name)}

    return sorted(names)
