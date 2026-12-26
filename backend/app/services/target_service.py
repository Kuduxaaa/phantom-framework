"""
Target use cases, including scope enforcement on creation.
"""

from typing import Any, List, Optional

from app.core.exceptions import ConflictError, InvalidValueError, NotFoundError, ScopeViolationError
from app.core.scope import extract_host, port_problem
from app.core.scope_patterns import is_valid_scope_pattern
from app.models import AnnotationKind, Target, TargetStatus, Workspace
from app.models.scan import ACTIVE_STATUSES
from app.repositories import AnnotationRepository, FileAttachmentRepository, ScanRepository, TargetRepository, findings_of_target
from app.schemas.target import TargetCreate, TargetRead, TargetUpdate
from app.services.base import BaseService
from app.services.workspace_service import WorkspaceService


class TargetService(BaseService):
    """
    Manage the targets of a workspace.
    """

    def __init__(self, session: Any, bus: Any, runner: Optional[Any] = None, engagement: Optional[Any] = None):
        """
        Args:
            session: Unit of work.
            bus: Event bus.
            runner: The scan runner, so deleting a target can first cancel
                the scans running against it; None where none is wired.
            engagement: The engagement runtime, so an agent that adds a
                target while the scope is off waits for the user; None
                where none is wired.
        """

        super().__init__(session, bus)
        self.runner = runner
        self.engagement = engagement

    @property
    def targets(self) -> TargetRepository:
        """
        Target repository bound to this unit of work.
        """

        return TargetRepository(self.session)

    async def get(self, target_id: int) -> Target:
        """
        Fetch a target that belongs to a workspace.

        Args:
            target_id: Target primary key.

        Returns:
            The target.

        Raises:
            NotFoundError: If the target does not exist in this workspace.
        """

        target = await self.targets.get(target_id)

        if target is None:
            raise NotFoundError('Target', target_id)

        return target

    async def read_many(self, targets: List[Target]) -> List[TargetRead]:
        """
        Serialise targets with their finding counts.

        Args:
            targets: Target entities.

        Returns:
            API representations in the same order.
        """

        counts = await self.targets.finding_counts([target.id for target in targets])

        return [
            TargetRead.model_validate(target).model_copy(update={'findings_count': counts.get(target.id, 0)})
            for target in targets
        ]

    async def read(self, target: Target) -> TargetRead:
        """
        Serialise one target.

        Args:
            target: Target entity.

        Returns:
            API representation.
        """

        return (await self.read_many([target]))[0]

    async def list(
        self,
        status:   Optional[TargetStatus] = None,
        search:   Optional[str] = None,
    ) -> List[TargetRead]:
        """
        List the targets of a workspace.

        Args:
            status: Optional status filter.
            search: Optional identifier substring.

        Returns:
            Targets ordered by identifier.
        """

        await WorkspaceService(self.session, self.bus).get()

        return await self.read_many(await self.targets.list_all(status, search))

    @staticmethod
    def ensure_in_scope(workspace: Workspace, identifier: str) -> str:
        """
        Normalise an identifier and verify it is in the workspace's scope.

        Args:
            workspace: Owning workspace.
            identifier: URL, host or wildcard typed by the user.

        Returns:
            The normalised host.

        Raises:
            InvalidValueError: If it names no host or a bad port.
            ScopeViolationError: If the scope is on and leaves it out.
        """

        problem = port_problem(identifier)

        if problem is not None:
            raise InvalidValueError(problem, details={'field': 'identifier'})

        host = extract_host(identifier)

        if not host or not is_valid_scope_pattern(host):
            raise InvalidValueError(f'{identifier!r} is not a host, URL or *.domain', details={'field': 'identifier'})

        if not workspace.scope.covers_host(host):
            raise ScopeViolationError(host, workspace.name)

        return host

    async def create(self, payload: TargetCreate) -> TargetRead:
        """
        Add a target to a workspace after enforcing scope.

        Args:
            payload: Validated input.

        Returns:
            The created target.

        Raises:
            ScopeViolationError: If the identifier is out of scope.
            ConflictError: If the workspace already has this target.
            ApprovalRequiredError: An agent adds it while the scope is
                off, and the user has not approved the host.
        """

        workspace = await WorkspaceService(self.session, self.bus).get()
        host = self.ensure_in_scope(workspace, payload.identifier)

        if await self.targets.find_by_identifier(host) is not None:
            raise ConflictError(f'{host} is already a target; one target covers every port of its host')

        if self.engagement is not None:
            await self.engagement.named(workspace, host)

        target = await self.targets.create({
            'identifier':  host,
            'target_type': payload.target_type,
            'description': payload.description,
            'is_wildcard': '*' in host,
            'status':      TargetStatus.ACTIVE,
        })

        await self.commit()

        result = await self.read(target)
        await self.announce('target.created', result.model_dump(mode='json'))

        return result

    async def update(self, target_id: int, payload: TargetUpdate) -> TargetRead:
        """
        Update a target.

        Args:
            target_id: Target primary key.
            payload: Fields to change.

        Returns:
            The updated target.
        """

        target = await self.get(target_id)

        await self.targets.update(target, payload.model_dump(exclude_unset=True))
        await self.commit()

        result = await self.read(target)
        await self.announce('target.updated', result.model_dump(mode='json'))

        return result

    async def delete(self, target_id: int) -> None:
        """
        Delete a target with its scans and findings, the annotations of
        the target and of those findings, and the findings' file
        attachments, in one transaction.

        Args:
            target_id: Target primary key.
        """

        target = await self.get(target_id)

        await self._cancel_scans(target_id)

        annotations = AnnotationRepository(self.session)

        await annotations.forget(AnnotationKind.FINDING, findings_of_target(target.id))
        await annotations.forget(AnnotationKind.TARGET, [target.id])
        await FileAttachmentRepository(self.session).drop_objects('finding', findings_of_target(target.id))
        await self.targets.delete(target)
        await self.commit()

        await self.announce('target.deleted', {'id': target_id})

    async def _cancel_scans(self, target_id: int) -> None:
        """
        Cancel the target's running or queued scans before it is deleted,
        so none keeps sending traffic or records a finding once the target
        is gone.
        """

        if self.runner is None:
            return

        scans = ScanRepository(self.session)

        for scan in await scans.list_all(target_id=target_id):
            if scan.status in ACTIVE_STATUSES:
                await self.runner.cancel(scan.id)
