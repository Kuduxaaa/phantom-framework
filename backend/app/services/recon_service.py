"""
Recon runs: start, read, stop, delete, and record a conclusion as a
finding (`docs/guides/recon.md`).

Starting needs the testing grant and a host of the vault's scope; a run
that sends traffic to it passes the emergency stop, the engagement rules
and, for an agent, the user's approval before it is stored.
"""

from typing import List, Optional
from urllib.parse import urlsplit

from app.core.agents.context import require
from app.core.agents.permissions import Action, Resource
from app.core.assets.hosts import canonical_host
from app.core.events import EventBus
from app.core.exceptions import InvalidStateError, InvalidValueError, NotFoundError, ScopeViolationError
from app.core.findings.remediation import CLOSED
from app.core.redaction import in_agent_call
from app.core.scope_patterns import join_port
from app.models import FindingStatus, ReconRun, ReconStatus
from app.repositories import ReconRunRepository
from app.runtime.recon import EVENT, STEPS, ReconRuntime
from app.runtime.safety import refuse_if_halted
from app.schemas.finding import FindingCreate, FindingUpdate
from app.schemas.recon import ReconCreate, ReconFindingCreate, ReconFindingRead, ReconRead, ReconSummary
from app.schemas.target import TargetCreate
from app.services.base import BaseService
from app.services.finding_service import FindingService
from app.services.recon_views import full, summary
from app.services.target_service import TargetService
from app.services.vault_service import VaultService


MAX_RUNNING = 3

MAX_RUNS = 100


def host_and_port(value: str) -> tuple:
    """
    The host of a name, `host:port` or URL, and its port when it names
    one.
    """

    text = value.strip()

    try:
        parts = urlsplit(text if '://' in text else f'//{f"[{text}]" if text.count(":") > 1 and not text.startswith("[") else text}')
        host, port = canonical_host(parts.hostname or ''), parts.port

    except ValueError:
        host, port = None, None

    if host is None:
        raise InvalidValueError('Enter a host name, an address or a URL', details={'field': 'host'})

    return host, None if port in (80, 443) else port


class ReconService(BaseService):
    """
    Recon use cases shared by REST and MCP.
    """

    def __init__(self, session, bus: EventBus, runtime: ReconRuntime):
        super().__init__(session, bus)

        self.runtime = runtime
        self.runs = ReconRunRepository(session)

    async def owned(self, vault_id: int, run_id: int) -> ReconRun:
        run = await self.runs.get(run_id)

        if run is None or run.vault_id != vault_id:
            raise NotFoundError('Recon run', run_id)

        return run

    async def list(self, vault_id: int) -> List[ReconSummary]:
        require(Resource.WORKSPACE, Action.READ, vault_id)
        await self.ensure_vault(vault_id)

        return [summary(run) for run in await self.runs.list(ReconRun.vault_id == vault_id, order_by=[ReconRun.id.desc()], limit=MAX_RUNS)]

    async def get(self, vault_id: int, run_id: int) -> ReconRead:
        require(Resource.WORKSPACE, Action.READ, vault_id)

        return full(await self.owned(vault_id, run_id))

    async def create(self, vault_id: int, payload: ReconCreate) -> ReconRead:
        """
        Start a run.

        Raises:
            InvalidValueError: Not a host.
            ScopeViolationError: The host is not in the vault's scope.
            InvalidStateError: Enough runs are going, or the emergency
                stop is on.
        """

        require(Resource.TESTING, Action.EXECUTE, vault_id)

        vault = await VaultService(self.session, self.bus).get(vault_id)
        host, port = host_and_port(payload.host)

        if not vault.scope.covers_host(join_port(host, port)):
            raise ScopeViolationError(host, vault.name)

        async with self.runtime.lock:
            if await self.runs.running(vault_id) >= MAX_RUNNING:
                raise InvalidStateError(f'At most {MAX_RUNNING} recon runs go at once; wait for one to finish', details={'limit': MAX_RUNNING})

            if payload.active:
                refuse_if_halted(self.runtime.safety, 'scan')

                if self.runtime.engagement is not None:
                    await self.runtime.engagement.authorize(vault, 'scan', host)

            run = await self.runs.add(ReconRun(
                vault_id=vault_id, host=host, port=port, active=payload.active, status=ReconStatus.RUNNING.value, actor='agent' if in_agent_call() else 'user',
                steps=[{'name': name, 'active': active, 'state': 'waiting', 'note': None} for name, active in STEPS if payload.active or not active], result={}, checks=[],
            ))
            await self.runs.prune(vault_id, MAX_RUNS)
            await self.commit()
            await self.session.refresh(run)
            created = full(run)
            self.runtime.launch(run.id)

        await self.runtime.announce(run)

        return created

    async def cancel(self, vault_id: int, run_id: int) -> ReconRead:
        require(Resource.TESTING, Action.EXECUTE, vault_id)

        run = await self.owned(vault_id, run_id)
        await self.runtime.stop(run_id)
        await self.session.refresh(run)

        return full(run)

    async def remove(self, vault_id: int, run_id: int) -> None:
        """
        Delete a run; what it added to Assets and findings stays.
        """

        require(Resource.WORKSPACE, Action.DELETE, vault_id)

        run = await self.owned(vault_id, run_id)
        await self.runtime.stop(run_id)
        await self.runs.delete(run)
        await self.commit()
        await self.announce(EVENT, {'action': 'deleted', 'run': {'id': run_id}}, vault_id=vault_id)

    async def record_finding(self, vault_id: int, run_id: int, payload: ReconFindingCreate) -> ReconFindingRead:
        """
        Record a conclusion as a finding, or return the open one that says
        the same about that address.

        Raises:
            InvalidStateError: The conclusion is not an issue, or the run
                is still going.
        """

        require(Resource.FINDINGS, Action.CREATE, vault_id)

        run = await self.owned(vault_id, run_id)
        check = next((item for item in run.checks or [] if item['id'] == payload.check), None)

        if check is None:
            raise NotFoundError('Recon check', payload.check)

        if check['state'] not in ('warn', 'bad'):
            raise InvalidStateError('Only an issue can become a finding', details={'state': check['state']})

        if run.status == ReconStatus.RUNNING.value:
            raise InvalidStateError('Wait until the run ends', details={'status': run.status})

        findings = FindingService(self.session, self.bus)
        target_id = await self._target_for(vault_id, run.host)
        existing = await self._known(findings, vault_id, target_id, check)

        if existing is None:
            created = await findings.create(vault_id, FindingCreate(
                target_id=target_id, title=check['title'] if run.host in check['title'] else f'{check["title"]} ({run.host})', severity=check['severity'], affected_url=check['url'],
                description=f'{check["text"]}\n\nFound by recon of {run.host}.'.strip(), remediation=check['fix'], cwe_id=check['cwe'], confidence='tentative' if check['suspected'] else 'firm',
            ))

            if check['suspected']:
                created = await findings.update(vault_id, created.id, FindingUpdate(status=FindingStatus.SUSPECTED))

            existing = created

        await self.session.refresh(run)
        run.checks = [{**item, 'finding_id': existing.id} if item['id'] == payload.check else item for item in run.checks]
        await self.commit()

        return ReconFindingRead(finding_id=existing.id, title=existing.title)

    async def _known(self, findings: FindingService, vault_id: int, target_id: int, check: dict) -> Optional[object]:
        """
        The open finding an earlier recording of this conclusion made.
        """

        for run in await self.runs.list(ReconRun.vault_id == vault_id, order_by=[ReconRun.id.desc()], limit=MAX_RUNS):
            for item in run.checks or []:
                if item['id'] != check['id'] or not item.get('finding_id'):
                    continue

                try:
                    found = await findings.get(vault_id, item['finding_id'])

                except NotFoundError:
                    continue

                if found.target_id == target_id and found.status not in CLOSED:
                    return found

        return None

    async def _target_for(self, vault_id: int, host: str) -> int:
        targets = TargetService(self.session, self.bus)
        existing = await targets.targets.find_by_identifier(vault_id, host)

        return existing.id if existing is not None else (await targets.create(vault_id, TargetCreate(identifier=host))).id
