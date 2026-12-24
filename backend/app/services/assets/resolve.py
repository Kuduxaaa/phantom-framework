"""
DNS resolution of a vault's names (`docs/guides/assets.md`, "Resolve
names").

Phantom asks the system resolver what each in-scope domain and subdomain
of the vault resolves to (A and AAAA, and the canonical name when it
differs) and, for domains, their mail servers, name servers and TXT
records (MX, NS, TXT, through `dnspython`), writes the answers as zone
records and imports them like a DNS zone: the addresses become `discovered` IP assets linked to their
names (`resolves_to`), scope-labelled like every other asset. Only the
resolver is asked; nothing is sent to the targets. At most MAX_NAMES
names per run, LOOKUPS at a time, each bounded by TIMEOUT. Resolving is
the user's: agents read the result in the inventory.

Find subdomains (`find_subdomains`) tries the built-in labels
(`app/core/assets/subdomain_words.py`) under each in-scope domain of the
vault. A domain that answers for a random label has wildcard DNS: every
name would resolve, so it is reported and skipped. What resolves is
imported the same way. This asks the domains' DNS servers about names
that may not exist, so it is noisier than resolving known names; at most
MAX_DOMAINS domains a run.
"""

import asyncio
import ipaddress
import secrets
import socket

import dns.exception
import dns.resolver

from dataclasses import dataclass, field
from typing import Iterable, List, Optional, Tuple


from app.core.assets.subdomain_words import WORDS
from app.core.assets.types import AssetType
from app.repositories.reach import reachable
from app.schemas.assets import ImportRequest, ImportResult


MAX_NAMES = 200
MAX_DOMAINS = 5
LOOKUPS = 16
TIMEOUT = 5.0


@dataclass
class Resolution:
    """
    What a run resolved.

    Attributes:
        zone: Zone records of every answer.
        resolved: Names with at least one address.
        failed: Names that did not resolve.
    """

    zone:     List[str] = field(default_factory=list)
    resolved: List[str] = field(default_factory=list)
    failed:   List[str] = field(default_factory=list)


def lookup(name: str) -> Tuple[Optional[str], List[str]]:
    """
    The canonical name and addresses of a name, from the system resolver.
    """

    try:
        answers = socket.getaddrinfo(name, None, proto=socket.IPPROTO_TCP, flags=socket.AI_CANONNAME)

    except (OSError, UnicodeError):
        return None, []

    canonical = next((entry[3] for entry in answers if entry[3]), None)
    addresses = sorted({str(entry[4][0]).split('%', 1)[0] for entry in answers})

    return (canonical.rstrip('.').lower() if canonical else None), addresses


RECORD_TYPES = ('MX', 'NS', 'TXT')


def records(name: str) -> List[str]:
    """
    MX, NS and TXT records of a domain as zone lines; empty when there are
    none or the resolver fails.
    """

    resolver = dns.resolver.Resolver()
    resolver.lifetime = TIMEOUT
    lines: List[str] = []

    for kind in RECORD_TYPES:
        try:
            answer = resolver.resolve(name, kind, raise_on_no_answer=False)

        except (dns.exception.DNSException, OSError):
            continue

        for item in answer:
            if kind == 'MX':
                lines.append(f'{name}. MX {item.preference} {str(item.exchange).rstrip(".")}.')

            elif kind == 'NS':
                lines.append(f'{name}. NS {str(item.target).rstrip(".")}.')

            else:
                text = b''.join(item.strings).decode('utf-8', 'replace').replace('"', "'")[:200]
                lines.append(f'{name}. TXT "{text}"')

    return lines


async def resolve(names: Iterable[str], domains: Iterable[str] = ()) -> Resolution:
    """
    Resolve names a few at a time and write their records.
    """

    result = Resolution()
    gate = asyncio.Semaphore(LOOKUPS)

    async def one(name: str) -> Tuple[str, Optional[str], List[str]]:
        async with gate:
            try:
                canonical, addresses = await asyncio.wait_for(asyncio.to_thread(lookup, name), timeout=TIMEOUT)

            except TimeoutError:
                return name, None, []

            return name, canonical, addresses

    async def extra(name: str) -> List[str]:
        async with gate:
            try:
                return await asyncio.wait_for(asyncio.to_thread(records, name), timeout=TIMEOUT * len(RECORD_TYPES))

            except TimeoutError:
                return []

    for lines in await asyncio.gather(*(extra(name) for name in domains)):
        result.zone.extend(lines)

    for name, canonical, addresses in await asyncio.gather(*(one(name) for name in names)):
        if not addresses:
            result.failed.append(name)
            continue

        result.resolved.append(name)

        if canonical and canonical != name:
            result.zone.append(f'{name}. CNAME {canonical}.')

        for address in addresses:
            kind = 'AAAA' if ipaddress.ip_address(address).version == 6 else 'A'
            result.zone.append(f'{canonical if canonical and canonical != name else name}. {kind} {address}')

    return result


async def in_scope_names(session, vault_id: int, wanted: Optional[List[str]]) -> List[str]:
    """
    The vault's in-scope domain and subdomain names to resolve: those
    asked for, or all of them; at most MAX_NAMES.
    """

    return (await reachable(session, vault_id, (AssetType.DOMAIN.value, AssetType.SUBDOMAIN.value), wanted))[:MAX_NAMES]


async def resolve_vault(facade, vault_id: int, wanted: Optional[List[str]]) -> Tuple[Resolution, Optional[ImportResult]]:
    """
    Resolve a vault's names and import the answers.
    """

    names = await in_scope_names(facade.session, vault_id, wanted)
    domains = set(await in_scope_domains(facade.session, vault_id, None))
    resolution = await resolve(names, [name for name in names if name in domains])

    if not resolution.zone:
        return resolution, None

    imported = await facade.imports.run(vault_id, ImportRequest(format='dns', content='\n'.join(resolution.zone), dry_run=False, review='discovered'))

    return resolution, imported


@dataclass
class Discovery:
    """
    What Find subdomains found.

    Attributes:
        domains: Domains tried.
        tried: Names asked.
        found: Names that resolved.
        wildcard: Domains skipped for wildcard DNS.
        zone: Zone records of the answers.
    """

    domains:  List[str] = field(default_factory=list)
    tried:    int = 0
    found:    List[str] = field(default_factory=list)
    wildcard: List[str] = field(default_factory=list)
    zone:     List[str] = field(default_factory=list)


async def in_scope_domains(session, vault_id: int, wanted: Optional[List[str]]) -> List[str]:
    """
    The vault's in-scope registrable domains, those asked for or all, at
    most MAX_DOMAINS.
    """

    return (await reachable(session, vault_id, (AssetType.DOMAIN.value,), wanted))[:MAX_DOMAINS]


async def discover(domains: Iterable[str], words: Iterable[str] = WORDS) -> Discovery:
    """
    Try the labels under each domain, skipping wildcard domains.
    """

    result = Discovery()
    labels = list(words)

    for domain in domains:
        result.domains.append(domain)
        probe = await resolve([f'phantom-{secrets.token_hex(6)}.{domain}'])

        if probe.resolved:
            result.wildcard.append(domain)
            continue

        names = [f'{label}.{domain}' for label in labels]
        result.tried += len(names)
        found = await resolve(names)
        result.found.extend(found.resolved)
        result.zone.extend(found.zone)

    return result


async def find_subdomains(facade, vault_id: int, wanted: Optional[List[str]]) -> Tuple[Discovery, Optional[ImportResult]]:
    """
    Find a vault's subdomains by name and import what resolves.
    """

    discovery = await discover(await in_scope_domains(facade.session, vault_id, wanted))

    if not discovery.zone:
        return discovery, None

    imported = await facade.imports.run(vault_id, ImportRequest(format='dns', content=chr(10).join(discovery.zone), dry_run=False, review='discovered'))

    return discovery, imported
