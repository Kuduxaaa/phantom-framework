"""
Per-engagement data policy (`docs/guides/vaults.md`, "Data policy").

A vault can keep its HTTP history for fewer days than the global
retention (`flow_days`; annotated flows and flows linked to findings as
evidence always stay), and can ask for secure deletion: stored file
contents of the vault are overwritten before they are removed, also
when the whole vault is deleted. Changing the policy is the user's
decision. Who may read the vault is set where agent access is granted
(per token, per vault).
"""

import asyncio

from typing import Any

from sqlalchemy import select

from app.core.agents.context import in_agent_call
from app.core.exceptions import NotFoundError, PermissionDeniedError
from app.core.files.storage import SECURE_MARKER
from app.models import Vault
from app.schemas.retention import RetentionLimits
from app.schemas.vault import VaultDataPolicy
from app.services.base import BaseService
from app.services.capture.retention_service import RetentionService
from app.utils.logger import logger


EVERY = 6 * 60 * 60


class VaultDataPolicyService(BaseService):
    """
    Read and change a vault's data policy.
    """

    def __init__(self, session: Any, bus: Any, storage: Any = None):
        super().__init__(session, bus)
        self.storage = storage

    async def vault(self, vault_id: int) -> Vault:
        vault = await self.session.get(Vault, vault_id)

        if vault is None:
            raise NotFoundError('Workspace', vault_id)

        return vault

    async def read(self, vault_id: int) -> VaultDataPolicy:
        return VaultDataPolicy.model_validate((await self.vault(vault_id)).data_policy or {})

    async def change(self, vault_id: int, policy: VaultDataPolicy) -> VaultDataPolicy:
        """
        Save the policy and mark the vault's storage for secure deletion
        (or clear the mark), then apply its retention once.
        """

        if in_agent_call():
            raise PermissionDeniedError('A workspace\'s data policy is a decision for the user', details={'action': 'vault_data_policy'})

        vault = await self.vault(vault_id)
        vault.data_policy = policy.model_dump(mode='json')
        await self.commit()

        if self.storage is not None:
            marker = self.storage.vault_dir(vault_id) / SECURE_MARKER

            if policy.secure_delete:
                marker.parent.mkdir(parents=True, exist_ok=True)
                marker.touch()
            elif marker.exists():
                marker.unlink()

        if policy.flow_days:
            await RetentionService(self.session, self.bus).enforce(vault_id, RetentionLimits(max_age_days=policy.flow_days))

        await self.announce('vault.data_policy', {'vault_id': vault_id}, vault_id=vault_id)

        return policy


async def apply_all(session_factory: Any, bus: Any) -> int:
    """
    Apply every vault's own retention once; how many flows went.
    """

    async with session_factory() as session:
        rows = (await session.execute(select(Vault.id, Vault.data_policy).where(Vault.data_policy.is_not(None)))).all()

    deleted = 0

    for vault_id, policy in rows:
        days = (policy or {}).get('flow_days')

        if not days:
            continue

        async with session_factory() as session:
            deleted += (await RetentionService(session, bus).enforce(vault_id, RetentionLimits(max_age_days=int(days)))).deleted

    return deleted


async def follow_vault_policies(session_factory: Any, bus: Any) -> None:
    """
    Apply vault retention every few hours.
    """

    while True:
        await asyncio.sleep(EVERY)

        try:
            await apply_all(session_factory, bus)
        except Exception:
            logger.exception('Vault data policies failed')
