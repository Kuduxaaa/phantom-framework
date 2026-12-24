"""
Probe web services (`docs/guides/assets.md`, "Probe web services").

Sends one `GET /` to each of the vault's in-scope web services (HTTP and
HTTPS services in the inventory, at their own ports, such as those Scan
ports found) and to each in-scope host without one (domains, subdomains
and addresses, over HTTPS and, when that fails, plain HTTP), or only to
the hosts asked for; at most MAX_HOSTS targets a run.
Each request goes out as a replay: the scope, the vault's engagement
rules and the emergency stop apply, and it is recorded in history. The
asset sync then reads those answers, so the technologies their headers
reveal, the services that answered and their endpoints join the
inventory like anything else seen in traffic.
"""

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

from sqlalchemy import select

from app.core.exceptions import PhantomError
from app.core.assets.types import AssetType
from app.models import Vault
from app.models.research_asset import ResearchAsset
from app.repositories.reach import own_policy
from app.schemas.assets import SyncResult
from app.schemas.proxy import ReplayRequest
from app.services.assets.ports import in_scope_hosts


MAX_HOSTS = 20

TIMEOUT = 15


@dataclass
class Probe:
    """
    What a run reached.

    Attributes:
        answered: (host, URL, status) of hosts that answered.
        failed: (host, reason) of hosts that did not.
    """

    answered: List[Tuple[str, str, int]] = field(default_factory=list)
    failed:   List[Tuple[str, str]] = field(default_factory=list)


WEB = {'http': 'http', 'https': 'https', 'http-proxy': 'http', 'https-alt': 'https'}


async def web_services(session: Any, vault_id: int) -> Dict[str, List[str]]:
    """
    The URLs of the web services the vault may ask by itself, by host.
    """

    policy = await own_policy(session, await session.get(Vault, vault_id))

    rows = await session.execute(
        select(ResearchAsset.attributes)
        .where(ResearchAsset.vault_id == vault_id)
        .where(ResearchAsset.asset_type == AssetType.SERVICE.value)
    )
    found: Dict[str, List[str]] = {}

    for (attributes,) in rows.all():
        attributes = attributes or {}
        scheme = WEB.get(str(attributes.get('protocol') or ''))
        host = str(attributes.get('host') or '').lower()

        if scheme and host and attributes.get('port'):
            bracketed = f'[{host}]' if ':' in host else host

            if not policy.covers_host(f'{bracketed}:{int(attributes["port"])}'):
                continue

            found.setdefault(host, []).append(f'{scheme}://{bracketed}:{int(attributes["port"])}/')

    return found


async def probe_hosts(proxy: Any, facade: Any, vault_id: int, wanted: Optional[List[str]]) -> Tuple[Probe, SyncResult]:
    """
    Ask each web service or host for its front page, then sync the
    inventory.
    """

    result = Probe()
    services = await web_services(facade.session, vault_id)
    hosts = await in_scope_hosts(facade.session, vault_id, wanted)
    targets: List[Tuple[str, List[str]]] = []

    for host in hosts:
        targets.append((host, services.get(host) or [f'https://{host}/', f'http://{host}/']))

    if wanted is None:
        targets.extend((host, urls) for host, urls in services.items() if host not in hosts)

    for host, urls in targets[:MAX_HOSTS]:
        answered = False
        reason = 'no answer'
        fallback = urls == [f'https://{host}/', f'http://{host}/']

        for url in urls:
            try:
                flow = await proxy.replay(vault_id, ReplayRequest(method='GET', url=url, headers=[], timeout=TIMEOUT))

            except PhantomError as error:
                reason = str(error)
                break

            if flow.status_code:
                answered = True
                result.answered.append((host, url, int(flow.status_code)))

                if fallback:
                    break

                continue

            reason = flow.error or reason

        if not answered:
            result.failed.append((host, reason))

    synced = await facade.sync.sync(vault_id)

    return result, synced
