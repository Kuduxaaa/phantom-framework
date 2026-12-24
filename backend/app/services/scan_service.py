"""
Scan use cases.

Validation happens here before anything is queued: the target must belong
to the vault, must not be a wildcard, the start URL must be in scope and
every engine must exist. Execution and lifecycle transitions belong to the
ScanRunner.
"""

from typing import List, Optional, TYPE_CHECKING

from sqlalchemy.ext.asyncio import AsyncSession

from app.core.agents.context import current_principal
from app.core.events import EventBus
from app.core.exceptions import InvalidStateError, InvalidValueError, NotFoundError, ScopeViolationError
from app.core.scope import extract_host
from app.engines.registry import EngineRegistry
from app.models import ExecutionEnvironment, Scan, ScanStatus, ScanType
from app.models.session_profile import SessionProfile
from app.services.scan_research_model import ensure_model
from app.services.scan_defaults import defaults as scan_defaults
from app.repositories import ScanRepository
from app.runtime.safety import refuse_if_halted
from app.schemas.scan import EngineInfo, ScanCreate, ScanDetail, ScanLogLine, ScanRead, ScanTrafficRead
from app.services.base import BaseService
from app.services.target_service import TargetService
from app.services.vault_service import VaultService


if TYPE_CHECKING:
    from app.runtime.scan_runner import ScanRunner


class ScanService(BaseService):
    """
    Start, inspect, cancel and delete scans.
    """

    def __init__(
        self,
        session:  AsyncSession,
        bus:      EventBus,
        runner:   'ScanRunner',
        registry: EngineRegistry,
    ):
        super().__init__(session, bus)

        self.runner = runner
        self.registry = registry

    @property
    def scans(self) -> ScanRepository:
        """
        Scan repository bound to this unit of work.
        """

        return ScanRepository(self.session)

    def engines(self) -> List[EngineInfo]:
        """
        Describe the engines available for scan pipelines.

        Returns:
            Engine descriptions.
        """

        return [
            EngineInfo(
                name        = engine.name,
                title       = engine.title,
                description = engine.description,
                consumes    = list(engine.consumes),
                produces    = list(engine.produces),
            )
            for engine in self.registry.available()
        ]

    async def get(self, vault_id: int, scan_id: int) -> Scan:
        """
        Fetch a scan that belongs to a vault.

        Args:
            vault_id: Owning vault.
            scan_id: Scan primary key.

        Returns:
            The scan with target and vault loaded.

        Raises:
            NotFoundError: If the scan does not exist in this vault.
        """

        scan = await self.scans.get_with_target(scan_id)

        if scan is None or scan.target.vault_id != vault_id:
            raise NotFoundError('Scan', scan_id)

        return scan

    async def list(
        self,
        vault_id:  int,
        target_id: Optional[int] = None,
        status:    Optional[ScanStatus] = None,
    ) -> List[ScanRead]:
        """
        List the scans of a vault.

        Args:
            vault_id: Owning vault.
            target_id: Restrict to one target.
            status: Restrict to one status.

        Returns:
            Scans, newest first.
        """

        await VaultService(self.session, self.bus).get(vault_id)

        return [ScanRead.from_entity(scan) for scan in await self.scans.list_for_vault(vault_id, target_id, status)]

    async def detail(self, vault_id: int, scan_id: int) -> ScanDetail:
        """
        Scan with its log: live from the runner while executing, stored after.

        Args:
            vault_id: Owning vault.
            scan_id: Scan primary key.

        Returns:
            Scan detail.
        """

        scan = await self.get(vault_id, scan_id)
        live = self.runner.snapshot(scan_id)
        log = live['log'] if live else (scan.result_summary or {}).get('log', [])
        progress = live['progress'] if live else {}

        return ScanDetail(
            **ScanRead.from_entity(scan).model_dump(),
            log      = [ScanLogLine(**line) for line in log],
            progress = progress,
        )

    async def traffic(self, vault_id: int, scan_id: int) -> ScanTrafficRead:
        """
        What a scan sent and found: live while it runs, stored after. Empty
        for a scan from before this was kept, and for one that ran on an
        execution environment.
        """

        scan = await self.get(vault_id, scan_id)
        live = self.runner.snapshot(scan_id)

        return ScanTrafficRead.model_validate((live or {}).get('traffic') or (scan.result_summary or {}).get('traffic') or {})

    async def create(self, vault_id: int, payload: ScanCreate) -> ScanRead:
        """
        Validate and queue a scan; without a `config` it uses the saved
        scan defaults.

        Args:
            vault_id: Owning vault.
            payload: Validated input.

        Returns:
            The queued scan.

        Raises:
            InvalidStateError: For wildcard targets.
            ScopeViolationError: If the start URL is out of scope.
            UnknownEngineError: If the pipeline references unknown engines.
            InvalidStateError: It researches and a model is connected, but
                none is chosen for it.
            EngagementHaltedError: The emergency stop is on.
            EngagementRefusedError: The vault's engagement rules refuse it.
        """

        refuse_if_halted(getattr(self.runner, 'safety', None), 'scan')

        if 'config' not in payload.model_fields_set:
            payload = payload.model_copy(update={'config': await scan_defaults(self.session)})

        target = await TargetService(self.session, self.bus).get(vault_id, payload.target_id)
        vault = await VaultService(self.session, self.bus).get(vault_id)

        if target.is_wildcard:
            raise InvalidStateError(
                f'{target.identifier} is a wildcard; add a concrete host as a target to scan it'
            )

        url = payload.url or f'https://{target.identifier}'

        if '://' not in url:
            url = f'https://{url}'

        if not vault.scope.allows(url):
            raise ScopeViolationError(extract_host(url) or url, vault.name)

        self.registry.validate(payload.config.engines)

        principal = current_principal()
        agent = principal is not None and principal.is_agent

        if 'research' in payload.config.engines and payload.environment_id is None and not agent:
            await ensure_model(self.session)

        engagement = getattr(self.runner, 'engagement', None)

        if engagement is not None:
            await engagement.authorize(vault, 'scan', url)

        if payload.environment_id is not None:
            environment = await self.session.get(ExecutionEnvironment, payload.environment_id)

            if environment is None or not environment.enabled or vault_id not in (environment.vault_ids or []):
                raise InvalidValueError('Choose an enabled execution environment approved for this workspace', details={'field': 'environment_id'})

        profile_id = payload.config.http.session_profile_id

        if profile_id is not None:
            if payload.environment_id is not None:
                raise InvalidValueError('A scan on an execution environment cannot sign in with a session account; run it here or pass headers', details={'field': 'config.http.session_profile_id'})

            profile = await self.session.get(SessionProfile, profile_id)

            if profile is None or profile.vault_id != vault_id:
                raise InvalidValueError('Choose a session account of this workspace', details={'field': 'config.http.session_profile_id'})

        scan = await self.scans.create({
            'target_id':    target.id,
            'scan_type':    ScanType.VULNERABILITY_SCAN,
            'status':       ScanStatus.QUEUED,
            'config':       {**payload.config.model_dump(mode='json'), 'url': url},
            'triggered_by': 'agent' if agent else 'manual',
            'agent_id':     principal.agent_id if agent else None,
            'environment_id': payload.environment_id,
        })

        await self.commit()

        scan = await self.get(vault_id, scan.id)
        result = ScanRead.from_entity(scan)

        await self.announce('scan.updated', result.model_dump(mode='json'), vault_id=vault_id)
        if payload.environment_id is None:
            await self.runner.submit(scan.id, vault_id)

        return result

    async def cancel(self, vault_id: int, scan_id: int) -> ScanRead:
        """
        Cancel a queued or running scan.

        Args:
            vault_id: Owning vault.
            scan_id: Scan primary key.

        Returns:
            The scan as it is now.

        Raises:
            InvalidStateError: If the scan already finished.
        """

        scan = await self.get(vault_id, scan_id)

        if not scan.is_active:
            raise InvalidStateError(f'Scan {scan_id} already {scan.status.value}')

        if not await self.runner.cancel(scan_id):
            raise InvalidStateError(f'Scan {scan_id} is finishing and can no longer be cancelled')

        await self.session.refresh(scan)

        return ScanRead.from_entity(scan)

    async def pause(self, vault_id: int, scan_id: int) -> ScanRead:
        """
        Pause a running scan before its next request.

        Raises:
            InvalidStateError: When the scan is not running here (queued,
                finished, cancelling, or running on an execution
                environment's worker).
        """

        scan = await self.get(vault_id, scan_id)

        if scan.status not in (ScanStatus.RUNNING, ScanStatus.PAUSED) or not await self.runner.pause(scan_id):
            raise InvalidStateError(f'Scan {scan_id} is {scan.status.value} and cannot be paused; only a scan running in Phantom can')

        await self.session.refresh(scan)

        return ScanRead.from_entity(scan)

    async def resume(self, vault_id: int, scan_id: int) -> ScanRead:
        """
        Resume a paused scan.

        Raises:
            InvalidStateError: When the scan is not paused.
        """

        scan = await self.get(vault_id, scan_id)

        if scan.status not in (ScanStatus.RUNNING, ScanStatus.PAUSED) or not await self.runner.resume(scan_id):
            raise InvalidStateError(f'Scan {scan_id} is {scan.status.value} and cannot be resumed')

        await self.session.refresh(scan)

        return ScanRead.from_entity(scan)

    async def delete(self, vault_id: int, scan_id: int) -> None:
        """
        Delete a finished scan. Its findings are kept and detached.

        Args:
            vault_id: Owning vault.
            scan_id: Scan primary key.

        Raises:
            InvalidStateError: If the scan is still active.
        """

        scan = await self.get(vault_id, scan_id)

        if scan.is_active:
            raise InvalidStateError('Cancel the scan before deleting it')

        await self.scans.delete(scan)
        await self.commit()

        await self.announce('scan.deleted', {'id': scan_id}, vault_id=vault_id)
