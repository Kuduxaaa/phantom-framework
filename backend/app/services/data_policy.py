"""
Per-engagement data policy (`docs/guides/workspace.md`, "Data policy").

A workspace can keep its HTTP history for fewer days than the global
retention (`flow_days`; annotated flows and flows linked to findings as
evidence always stay), and can ask for secure deletion: stored file
contents of the workspace are overwritten before they are removed, also
when the whole workspace is deleted. Changing the policy is the user's
decision. Who may read the workspace is set where agent access is granted
(per token).
"""

import asyncio

from typing import Any


from app.core.agents.context import in_agent_call
from app.core.exceptions import PermissionDeniedError
from app.core.files.storage import SECURE_MARKER
from app.models import Workspace, current_workspace
from app.schemas.retention import RetentionLimits
from app.schemas.workspace import DataPolicy
from app.services.base import BaseService
from app.services.capture.retention_service import RetentionService
from app.utils.logger import logger


EVERY = 6 * 60 * 60


class DataPolicyService(BaseService):
    """
    Read and change a workspace's data policy.
    """

    def __init__(self, session: Any, bus: Any, storage: Any = None):
        super().__init__(session, bus)
        self.storage = storage

    async def workspace(self) -> Workspace:
        return await current_workspace(self.session)

    async def read(self) -> DataPolicy:
        return DataPolicy.model_validate((await self.workspace()).data_policy or {})

    async def change(self, policy: DataPolicy) -> DataPolicy:
        """
        Save the policy and mark the workspace's storage for secure deletion
        (or clear the mark), then apply its retention once.
        """

        if in_agent_call():
            raise PermissionDeniedError('A workspace\'s data policy is a decision for the user', details={'action': 'data_policy'})

        workspace = await self.workspace()
        workspace.data_policy = policy.model_dump(mode='json')
        await self.commit()

        if self.storage is not None:
            marker = self.storage.content_dir() / SECURE_MARKER

            if policy.secure_delete:
                marker.parent.mkdir(parents=True, exist_ok=True)
                marker.touch()
            elif marker.exists():
                marker.unlink()

        if policy.flow_days:
            await RetentionService(self.session, self.bus).enforce(RetentionLimits(max_age_days=policy.flow_days))

        await self.announce('workspace.data_policy', {})

        return policy


async def apply_all(session_factory: Any, bus: Any) -> int:
    """
    Apply the policy's own retention once; how many flows went.
    """

    async with session_factory() as session:
        days = ((await current_workspace(session)).data_policy or {}).get('flow_days')

        if not days:
            return 0

        return (await RetentionService(session, bus).enforce(RetentionLimits(max_age_days=int(days)))).deleted


async def follow_workspace_policies(session_factory: Any, bus: Any) -> None:
    """
    Apply workspace retention every few hours.
    """

    while True:
        await asyncio.sleep(EVERY)

        try:
            await apply_all(session_factory, bus)
        except Exception:
            logger.exception('Workspace data policies failed')
