"""
Target use cases, including scope enforcement on creation.
"""

from typing import List, Optional

from app.core.exceptions import ConflictError, InvalidValueError, NotFoundError, ScopeViolationError
from app.core.scope import extract_host, port_problem
from app.core.scope_patterns import is_valid_scope_pattern
from app.models import AnnotationKind, Target, TargetStatus, Vault
from app.repositories import AnnotationRepository, FileAttachmentRepository, TargetRepository, findings_of_target
from app.schemas.target import TargetCreate, TargetRead, TargetUpdate
from app.services.base import BaseService
from app.services.vault_service import VaultService


class TargetService(BaseService):
    """
    Manage the targets of a vault.
    """

    @property
    def targets(self) -> TargetRepository:
        """
        Target repository bound to this unit of work.
        """

        return TargetRepository(self.session)

    async def get(self, vault_id: int, target_id: int) -> Target:
        """
        Fetch a target that belongs to a vault.

        Args:
            vault_id: Owning vault.
            target_id: Target primary key.

        Returns:
            The target.

        Raises:
            NotFoundError: If the target does not exist in this vault.
        """

        target = await self.targets.get(target_id)

        if target is None or target.vault_id != vault_id:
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
        vault_id: int,
        status:   Optional[TargetStatus] = None,
        search:   Optional[str] = None,
    ) -> List[TargetRead]:
        """
        List the targets of a vault.

        Args:
            vault_id: Owning vault.
            status: Optional status filter.
            search: Optional identifier substring.

        Returns:
            Targets ordered by identifier.
        """

        await VaultService(self.session, self.bus).get(vault_id)

        return await self.read_many(await self.targets.list_for_vault(vault_id, status, search))

    @staticmethod
    def ensure_in_scope(vault: Vault, identifier: str) -> str:
        """
        Normalise an identifier and verify it is in the vault's scope.

        Args:
            vault: Owning vault.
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

        if not vault.scope.covers_host(host):
            raise ScopeViolationError(host, vault.name)

        return host

    async def create(self, vault_id: int, payload: TargetCreate) -> TargetRead:
        """
        Add a target to a vault after enforcing scope.

        Args:
            vault_id: Owning vault.
            payload: Validated input.

        Returns:
            The created target.

        Raises:
            ScopeViolationError: If the identifier is out of scope.
            ConflictError: If the vault already has this target.
        """

        vault = await VaultService(self.session, self.bus).get(vault_id)
        host = self.ensure_in_scope(vault, payload.identifier)

        if await self.targets.find_by_identifier(vault_id, host) is not None:
            raise ConflictError(f'{host} is already a target in this workspace')

        target = await self.targets.create({
            'vault_id':    vault_id,
            'identifier':  host,
            'target_type': payload.target_type,
            'description': payload.description,
            'is_wildcard': '*' in host,
            'status':      TargetStatus.ACTIVE,
        })

        await self.commit()

        result = await self.read(target)
        await self.announce('target.created', result.model_dump(mode='json'), vault_id=vault_id)

        return result

    async def update(self, vault_id: int, target_id: int, payload: TargetUpdate) -> TargetRead:
        """
        Update a target.

        Args:
            vault_id: Owning vault.
            target_id: Target primary key.
            payload: Fields to change.

        Returns:
            The updated target.
        """

        target = await self.get(vault_id, target_id)

        await self.targets.update(target, payload.model_dump(exclude_unset=True))
        await self.commit()

        result = await self.read(target)
        await self.announce('target.updated', result.model_dump(mode='json'), vault_id=vault_id)

        return result

    async def delete(self, vault_id: int, target_id: int) -> None:
        """
        Delete a target with its scans and findings, the annotations of
        the target and of those findings, and the findings' file
        attachments, in one transaction.

        Args:
            vault_id: Owning vault.
            target_id: Target primary key.
        """

        target = await self.get(vault_id, target_id)
        annotations = AnnotationRepository(self.session)

        await annotations.forget(AnnotationKind.FINDING, findings_of_target(target.id))
        await annotations.forget(AnnotationKind.TARGET, [target.id])
        await FileAttachmentRepository(self.session).drop_objects(vault_id, 'finding', findings_of_target(target.id))
        await self.targets.delete(target)
        await self.commit()

        await self.announce('target.deleted', {'id': target_id}, vault_id=vault_id)
