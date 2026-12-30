"""
The recon executor (`docs/guides/recon.md`).

A run is a list of steps. The quiet ones (DNS, registration, public
certificate and archive records) ask the DNS and third parties and never
the host; they run side by side. The others send traffic to the host and
run one after another, each after the scope, the networks the scope
excludes, the engagement rules and the emergency stop have admitted it.

Each step writes what it learned as soon as it ends, so a run can be read
while it goes and whatever ends it. A step that fails leaves the others
alone. A run left going by a previous process is marked stopped.
"""

import asyncio
import contextvars
import json

from datetime import datetime, timezone
from typing import Any, Awaitable, Callable, Dict, List, Optional, Tuple

import httpx

from sqlalchemy.exc import IntegrityError

from app.core.assets.certificates import certificate_evidence
from app.core.assets.drafts import Evidence
from app.core.assets.hosts import is_ip, registrable_domain
from app.core.assets.imports.records import parse_nmap
from app.core.assets.keys import endpoint_draft, host_draft, technology_draft
from app.core.assets.ports import PORTS, HostPorts, nmap_xml, scan
from app.core.assets.structure import with_parents
from app.core.assets.types import Actor, RelationKind, ReviewState, SourceKind
from app.core.engagement import rules_from
from app.core.events import Event, EventBus
from app.core.exceptions import PhantomError
from app.core.recon.archive import archive_url, read_archive
from app.core.recon.checks import Check
from app.core.recon.dns_records import ask, read_zone, zone_checks
from app.core.recon.exposure import exposure_check
from app.core.recon.libraries import library_checks
from app.core.recon.names import is_public_name
from app.core.recon.page import header_checks, page_technologies, page_title
from app.core.recon.registration import rdap_url, read_registration, registration_checks
from app.core.recon.takeover import service_of, takeover_check
from app.core.recon.tls import HANDSHAKES, inspect_async, tls_checks, tls_record
from app.core.scope_patterns import join_port
from app.core.scope_resolve import resolved_refusal
from app.models import ReconRun, ReconStatus, current_workspace
from app.repositories import ReconRunRepository
from app.schemas.assets.providers import ProviderLookup
from app.schemas.proxy import ReplayRequest
from app.services.assets.facade import AssetServices
from app.services.assets.ports import address_of
from app.services.assets.providers import ProviderService
from app.services.assets.records import Source
from app.services.assets.resolve import discover
from app.services.assets.writer import AssetWriter
from app.services.proxy_service import ProxyService
from app.services.recon_views import summary
from app.utils.logger import logger


EVENT = 'recon.updated'

RESTART_REASON = 'Interrupted: the workstation restarted while the run was going'

MAX_NAMES = 200
MAX_PAGES = 6
MAX_NAME_PAGES = 20
MAX_ENDPOINTS = 300
MAX_BYTES = 20 * 1024 * 1024

CHUNK = 64 * 1024

ASK_TIMEOUT = 45.0
PAGE_TIMEOUT = 15

STEPS: Tuple[Tuple[str, bool], ...] = (
    ('dns', False), ('registration', False), ('subdomains', False), ('archive', False),
    ('ports', True), ('web', True), ('tls', True), ('names', True),
)

WEB_PORTS = {'http': 'http', 'https': 'https', 'http-proxy': 'http', 'https-alt': 'https'}


class Skip(Exception):
    """
    A step that does not apply, with the reason shown for it.
    """


async def record_text(response: httpx.Response) -> str:
    """
    The body of a public record, read no further than it may be long.

    Raises:
        Skip: There is no record.
        ValueError: The service moved off TLS, failed or sent too much.
    """

    if response.url.scheme != 'https':
        raise ValueError('the service moved to an address without TLS')

    if response.status_code == 404:
        raise Skip('No record is published')

    if response.status_code != 200:
        raise ValueError(f'{response.url.host} answered {response.status_code}')

    body = bytearray()

    async for chunk in response.aiter_bytes(CHUNK):
        body += chunk

        if len(body) > MAX_BYTES:
            raise ValueError(f'{response.url.host} sent more than {MAX_BYTES // 1_048_576} MiB')

    return body.decode(response.encoding or 'utf-8', 'replace')


def web_url(scheme: str, host: str, port: int) -> str:
    named = f'[{host}]' if ':' in host else host

    return f'{scheme}://{named}/' if port == {'http': 80, 'https': 443}[scheme] else f'{scheme}://{named}:{port}/'


def body_of(flow: Any) -> str:
    body = flow.response_body

    return body.content if body is not None and body.encoding == 'utf-8' else ''


class Run:
    """
    One run being carried out.
    """

    def __init__(self, runtime: 'ReconRuntime', run_id: int):
        self.runtime = runtime
        self.id = run_id
        self.reason: Optional[str] = None
        self.task: Optional[asyncio.Task] = None
        self.lock = asyncio.Lock()
        self.result: Dict[str, Any] = {}
        self.open: List[Tuple[int, str]] = []

    async def main(self) -> None:
        try:
            async with self.runtime.sessions() as session:
                run = await session.get(ReconRun, self.id)

                if run is None or run.status != ReconStatus.RUNNING.value:
                    return

                self.host, self.port, self.active, self.actor = run.host, run.port, run.active, run.actor

            self.domain = registrable_domain(self.host) or self.host
            self.public = is_public_name(self.host)

            await asyncio.gather(*(self.step(name) for name, active in STEPS if not active))

            if self.active:
                for name, active in STEPS:
                    if active:
                        await self.step(name)

            await self.finish(ReconStatus.COMPLETED)

        except asyncio.CancelledError:
            await self.finish(ReconStatus.CANCELLED if self.reason == 'cancel' else ReconStatus.STOPPED, {'halted': 'The emergency stop was turned on'}.get(self.reason or '', None if self.reason == 'cancel' else RESTART_REASON))

        except Exception as error:
            logger.exception('Recon run %d failed', self.id)
            await self.finish(ReconStatus.FAILED, f'{type(error).__name__}: {error}'[:500])

    async def step(self, name: str) -> None:
        """
        Carry out one step and keep what it learned.
        """

        await self.write(name, 'running')

        try:
            learned, checks = await getattr(self, name)()

        except Skip as skipped:
            await self.write(name, 'skipped', str(skipped))

        except (PhantomError, httpx.HTTPError, OSError, ValueError) as error:
            await self.write(name, 'failed', (str(error) or type(error).__name__)[:300])

        else:
            self.result[name] = learned
            await self.write(name, 'done', None, learned, checks)

    async def write(self, name: str, state: str, note: Optional[str] = None, learned: Any = None, checks: Optional[List[Check]] = None) -> None:
        async with self.lock, self.runtime.sessions() as session:
            run = await session.get(ReconRun, self.id)

            if run is None:
                return

            run.steps = [{**step, 'state': state, 'note': note} if step['name'] == name else step for step in run.steps]

            if learned is not None:
                run.result = {**run.result, name: learned}

            if checks:
                run.checks = [*run.checks, *(check.record() for check in checks)]

            await session.commit()
            await session.refresh(run)
            await self.runtime.announce(run)

    async def finish(self, status: ReconStatus, error: Optional[str] = None) -> None:
        async with self.lock, self.runtime.sessions() as session:
            run = await session.get(ReconRun, self.id)

            if run is None or run.status != ReconStatus.RUNNING.value:
                return

            run.status = status.value
            run.error = error
            run.finished_at = datetime.now(timezone.utc)

            if status != ReconStatus.COMPLETED:
                run.steps = [{**step, 'state': 'stopped'} if step['state'] in ('waiting', 'running') else step for step in run.steps]

            await session.commit()
            await session.refresh(run)
            await self.runtime.announce(run)

    async def keep(self, step: str, evidence: List[Evidence], kind: SourceKind = SourceKind.PROVIDER) -> None:
        """
        Add what a step found to Assets, waiting for review. Captured
        traffic may add the same host at that moment; then it is written
        again beside it.
        """

        if not evidence:
            return

        for last in (False, False, True):
            try:
                return await self.add(step, evidence, kind)

            except IntegrityError:
                if last:
                    raise ValueError('Assets were busy; look again') from None

    async def add(self, step: str, evidence: List[Evidence], kind: SourceKind) -> None:
        async with self.runtime.writing, self.runtime.sessions() as session:
            workspace = await current_workspace(session)
            source = Source(kind, f'recon:{self.id}:{step}', None, datetime.now(timezone.utc))
            writer = AssetWriter(session, workspace.scope, actor=Actor.AGENT if self.actor == 'agent' else Actor.USER, review=ReviewState.DISCOVERED)
            stats = await writer.write([(source, item) for item in evidence])
            await session.commit()
            await AssetServices(session, self.runtime.bus).inventory.changed('imported', sorted(stats.created_ids))

    async def fetch(self, url: str) -> str:
        """
        Read a public record.
        """

        async with httpx.AsyncClient(transport=self.runtime.transport, timeout=ASK_TIMEOUT, follow_redirects=True, max_redirects=4) as client:
            try:
                async with client.stream('GET', url, headers={'Accept': 'application/json, application/rdap+json'}) as response:
                    return await record_text(response)

            except httpx.TimeoutException as error:
                raise TimeoutError(f'{httpx.URL(url).host} did not answer in time') from error

    def need_public(self) -> None:
        if not self.public:
            raise Skip('An address has no public name records' if is_ip(self.host) else 'An internal name has no public records')

    async def admitted(self, count: int, port: Optional[int] = None) -> str:
        """
        The address to connect to, once everything that may refuse has
        admitted `count` connections.
        """

        async with self.runtime.sessions() as session:
            workspace = await current_workspace(session)
            scope, rules = workspace.scope, rules_from(workspace.engagement)

        if not scope.covers_host(join_port(self.host, port)):
            raise Skip('Outside the scope')

        if self.runtime.safety is not None:
            self.runtime.safety.check('scan')

        address = await address_of(self.host)

        if address is None:
            raise Skip('The name does not resolve')

        refused = await resolved_refusal(scope, address)

        if refused:
            raise Skip(refused)

        if self.runtime.engagement is not None:
            refusal = self.runtime.engagement.admit(rules, count)

            if refusal is not None:
                raise Skip(refusal.message)

        return address

    async def get(self, url: str) -> Any:
        """
        GET a page of the workspace's scope as a recorded request.
        """

        async with self.runtime.sessions() as session:
            return await ProxyService(session, self.runtime.bus, self.runtime.safety, self.runtime.engagement).replay(
                ReplayRequest(method='GET', url=url, headers=[], timeout=PAGE_TIMEOUT),
            )

    async def dns(self) -> Tuple[Any, List[Check]]:
        self.need_public()

        zone = await asyncio.to_thread(read_zone, self.host, self.domain, self.runtime.ask)

        if all(answer is None for answer in zone.records.values()):
            raise ValueError('The DNS did not answer')

        if not any(zone.records.values()):
            return {'records': {}}, [Check('dns.none', 'The name has no DNS records', 'info')]

        draft = host_draft(self.host)

        if draft is not None:
            evidence = with_parents(draft)

            for address in [*(zone.records.get('A') or []), *(zone.records.get('AAAA') or [])]:
                peer = host_draft(address)

                if peer is not None:
                    evidence.link(draft, RelationKind.RESOLVES_TO, evidence.add(peer))

            await self.keep('dns', [evidence])

        return {'records': {kind: found for kind, found in zone.records.items() if found}}, zone_checks(zone)

    async def registration(self) -> Tuple[Any, List[Check]]:
        self.need_public()

        found = read_registration(json.loads(await self.fetch(rdap_url(self.domain))))

        return found, registration_checks(found)

    async def subdomains(self) -> Tuple[Any, List[Check]]:
        self.need_public()

        names: Dict[str, str] = {}
        notes: List[str] = []

        async with self.runtime.sessions() as session:
            try:
                for name in await ProviderService(session, self.runtime.bus, self.runtime.settings, self.runtime.transport).names(ProviderLookup(provider='crtsh', domain=self.host)):
                    names[name] = 'certificates'

            except PhantomError as error:
                notes.append(f'{error}. Public certificates may name more; look again later')

        guessed = await self.runtime.guess([self.host])

        if guessed.wildcard:
            notes.append('Every name under it resolves (wildcard DNS), so common names were not tried')

        for name in guessed.found:
            names.setdefault(name, 'common names')

        names.pop(self.host, None)
        found = sorted(names)
        rows = await self.resolved(found[:MAX_NAMES])

        for row in rows:
            row['source'] = names[row['name']]

        evidence = []

        for name in found:
            draft = host_draft(name, 0.6)

            if draft is not None:
                evidence.append(with_parents(draft))

        await self.keep('subdomains', evidence)
        rows.sort(key=lambda row: (not row['addresses'], row['name']))

        return {'names': rows, 'total': len(found), 'notes': notes}, []

    async def resolved(self, names: List[str]) -> List[Dict[str, Any]]:
        """
        The CNAME and addresses of names, and whether each is in scope.
        """

        gate = asyncio.Semaphore(16)

        async with self.runtime.sessions() as session:
            scope = (await current_workspace(session)).scope

        async def one(name: str) -> Dict[str, Any]:
            async with gate:
                cname = await asyncio.to_thread(self.runtime.ask, name, 'CNAME')
                addresses = await asyncio.to_thread(self.runtime.ask, name, 'A')

            return {'name': name, 'addresses': (addresses or [])[:8], 'cname': cname[0] if cname else None, 'in_scope': scope.covers_host(name), 'url': None, 'status': None, 'title': None}

        return list(await asyncio.gather(*(one(name) for name in names)))

    async def archive(self) -> Tuple[Any, List[Check]]:
        self.need_public()

        whole = self.host == self.domain

        try:
            text = await self.fetch(archive_url(self.host, whole))

        except TimeoutError:
            if not whole:
                raise

            text = await self.fetch(archive_url(self.host, False))

        found = read_archive(self.host, text)
        merged = Evidence()

        for item in found['urls'][:MAX_ENDPOINTS]:
            url = httpx.URL(item['url'])

            merged.merge(with_parents(endpoint_draft('GET', url.scheme, url.host, url.port or (443 if url.scheme == 'https' else 80), url.path or '/', 0.4)))

        if merged.assets:
            await self.keep('archive', [merged])

        return found, []

    async def ports(self) -> Tuple[Any, List[Check]]:
        """
        The common ports of the host, or only the one the run names: a
        user who points at `host:8443` did not ask for the rest.
        """

        async with self.runtime.sessions() as session:
            scope = (await current_workspace(session)).scope

        wanted = [port for port in ([self.port] if self.port else sorted(PORTS)) if scope.covers_host(join_port(self.host, port))]

        if not wanted:
            raise Skip('None of the ports checked is in the scope')

        address = await self.admitted(len(wanted), wanted[0])
        found: HostPorts = await scan(address, None if address == self.host else self.host, wanted)
        self.open = [(port, PORTS.get(port, 'unknown')) for port in sorted(found.open)]

        if found.open:
            items, _report = parse_nmap(nmap_xml([found]))
            await self.keep('ports', [evidence for _row, evidence, _fields in items], SourceKind.IMPORT)

        checks = [check for port, service in self.open if (check := exposure_check(port, service)) is not None]

        return {'address': address, 'checked': len(wanted), 'open': [{'port': port, 'service': service, 'product': found.open.get(port)} for port, service in self.open]}, checks

    async def web(self) -> Tuple[Any, List[Check]]:
        urls: List[List[str]] = [[web_url(WEB_PORTS[service], self.host, port)] for port, service in self.open if service in WEB_PORTS and port != self.port]

        if self.port:
            urls.insert(0, [web_url('https', self.host, self.port), web_url('http', self.host, self.port)])
        elif not urls and 'ports' not in self.result:
            urls = [[web_url('https', self.host, 443), web_url('http', self.host, 80)]]

        pages: List[Dict[str, Any]] = []
        checks: List[Check] = []
        evidence: List[Evidence] = []
        reason = 'No web service answered'

        for choices in urls[:MAX_PAGES]:
            for url in choices:
                try:
                    flow = await self.get(url)

                except PhantomError as error:
                    reason = str(error)

                    continue

                if not flow.status_code:
                    reason = flow.error or reason

                    continue

                technologies = page_technologies(flow.response_headers, body_of(flow))
                location = next((value for name, value in flow.response_headers if name.lower() == 'location'), None)

                pages.append({
                    'url': url, 'status': flow.status_code, 'title': page_title(body_of(flow)), 'location': location, 'flow_id': flow.id,
                    'technologies': [{'name': item.name, 'version': item.version} for item in technologies],
                })
                checks += header_checks(url, flow.status_code, flow.response_headers, technologies)
                checks += await library_checks(technologies)
                host = host_draft(self.host)

                if host is not None:
                    found = with_parents(host)

                    for item in technologies:
                        draft = technology_draft(item.name, item.confidence)

                        if draft is not None:
                            found.link(host, RelationKind.USES, found.add(draft), item.confidence, version=item.version, evidence=item.evidence)

                    evidence.append(found)

                break

        if not pages:
            raise Skip(reason)

        await self.keep('web', evidence, SourceKind.IMPORT)

        return {'pages': pages}, checks

    async def tls(self) -> Tuple[Any, List[Check]]:
        ports = [port for port, service in self.open if WEB_PORTS.get(service) == 'https']
        secured = [httpx.URL(page['url']).port or 443 for page in (self.result.get('web') or {}).get('pages', []) if page['url'].startswith('https://')]
        ports = sorted({*ports, *secured}) or ([443] if 'ports' not in self.result else [])

        services: List[Dict[str, Any]] = []
        checks: List[Check] = []
        evidence: List[Evidence] = []

        for port in ports[:4]:
            address = await self.admitted(HANDSHAKES, port)
            found = await inspect_async(address, port, None if address == self.host else self.host)

            if found is not None:
                services.append(tls_record(found, self.host, port))
                checks += tls_checks(found, self.host, port)
                evidence.append(certificate_evidence(self.host, port, found.certificate))

        if not services:
            raise Skip('No service speaks TLS')

        await self.keep('tls', evidence, SourceKind.IMPORT)

        return {'services': services}, checks

    async def names(self) -> Tuple[Any, List[Check]]:
        """
        Ask the live names in scope for their front page, and look for
        ones left pointing at a service nobody claims.
        """

        rows = list((self.result.get('subdomains') or {}).get('names') or [])
        own = ((self.result.get('dns') or {}).get('records') or {}).get('CNAME')

        if own:
            rows.insert(0, {'name': self.host, 'addresses': [], 'cname': own[0], 'in_scope': True})

        if not rows:
            raise Skip('No other names were found')

        checks: List[Check] = []
        asked = 0

        for row in sorted((row for row in rows if row['in_scope'] and (row['addresses'] or row['cname'])), key=lambda row: not (row['cname'] and service_of(row['cname']))):
            body = None
            exists = True

            if row['cname'] and service_of(row['cname']):
                answers = [await asyncio.to_thread(self.runtime.ask, row['cname'], kind) for kind in ('A', 'CNAME')]
                exists = any(answer is None or answer for answer in answers)

            if exists and asked < MAX_NAME_PAGES:
                asked += 1

                for url in (web_url('https', row['name'], 443), web_url('http', row['name'], 80)):
                    try:
                        flow = await self.get(url)

                    except PhantomError:
                        break

                    if flow.status_code:
                        body = body_of(flow)
                        row.update({'url': url, 'status': flow.status_code, 'title': page_title(body)})

                        break

            if row['cname']:
                lead = takeover_check(row['name'], row['cname'], exists, body)

                if lead is not None:
                    checks.append(lead)

        async with self.lock, self.runtime.sessions() as session:
            run = await session.get(ReconRun, self.id)

            if run is not None and run.result.get('subdomains'):
                run.result = {**run.result, 'subdomains': {**run.result['subdomains'], 'names': [row for row in rows if row['name'] != self.host]}}
                await session.commit()

        return {'asked': asked}, checks


class ReconRuntime:
    """
    The runs going on this workstation.

    Attributes:
        lock: Serialises start decisions.
        writing: Serialises writes to Assets: steps that run side by side
            find the same hosts.
        transport: HTTP transport for public records (replaced in tests).
        ask: Asks the DNS (replaced in tests).
        guess: Tries common names under domains (replaced in tests).
    """

    def __init__(self, session_factory: Any, bus: EventBus, settings: Any, safety: Any = None, engagement: Any = None):
        self.sessions = session_factory
        self.bus = bus
        self.settings = settings
        self.safety = safety
        self.engagement = engagement
        self.lock = asyncio.Lock()
        self.writing = asyncio.Lock()
        self.transport: Optional[httpx.AsyncBaseTransport] = None
        self.ask: Callable[[str, str], Any] = ask
        self.guess: Callable[[List[str]], Awaitable[Any]] = discover
        self.runs: Dict[int, Run] = {}

    async def announce(self, run: ReconRun) -> None:
        await self.bus.publish(Event(EVENT, {'action': 'updated', 'run': summary(run).model_dump(mode='json')}))

    async def recover(self) -> None:
        async with self.sessions() as session:
            await ReconRunRepository(session).stop_running(RESTART_REASON)
            await session.commit()

    def launch(self, run_id: int) -> None:
        """
        Carry out a stored run. It works in a context of its own: whoever
        asked was checked when it was created.
        """

        run = Run(self, run_id)
        self.runs[run_id] = run
        run.task = asyncio.get_running_loop().create_task(run.main(), name=f'recon-{run_id}', context=contextvars.Context())
        run.task.add_done_callback(lambda _task: self.runs.pop(run_id, None))

    async def stop(self, run_id: int, reason: str = 'cancel') -> bool:
        """
        End a run and wait until its state is written.
        """

        run = self.runs.get(run_id)

        if run is None or run.task is None or run.task.done():
            return False

        run.reason = reason
        run.task.cancel()
        await asyncio.gather(run.task, return_exceptions=True)

        return True

    async def cancel_all(self) -> int:
        """
        End every run (the emergency stop).
        """

        return sum([await self.stop(run_id, 'halted') for run_id in list(self.runs)])

    async def close(self) -> None:
        for run_id in list(self.runs):
            await self.stop(run_id, 'shutdown')
