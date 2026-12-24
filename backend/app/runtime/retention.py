"""
Scheduled history retention.

A background task applies the saved retention policy (`proxy.retention`)
to every vault every `interval_minutes`, while the policy is enabled and
sets at least one limit. Saving a policy restarts the interval, so a new
policy first runs one full interval after it was saved; `POST
/vaults/{id}/flows/prune` applies it at once. Each vault is pruned in its
own transaction, so a failure in one vault does not stop the others.
"""

import asyncio

from datetime import datetime, timezone
from typing import Optional

from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.core.events import EventBus
from app.schemas.retention import RetentionPolicy, RetentionRun, RetentionSettings
from app.services.capture import RetentionService
from app.utils.logger import logger


MINUTE = 60.0


class RetentionRuntime:
    """
    Retention policy in effect and its periodic task.

    Attributes:
        policy: Saved policy.
        last_run: Outcome of the last scheduled run.
    """

    def __init__(self, session_factory: async_sessionmaker[AsyncSession], bus: EventBus):
        self._session_factory = session_factory
        self._bus = bus
        self._task: Optional[asyncio.Task] = None
        self._wake = asyncio.Event()

        self.policy = RetentionPolicy()
        self.last_run: Optional[RetentionRun] = None

    async def load(self) -> None:
        """
        Load the saved policy; nothing is pruned if it cannot be read.
        """

        try:
            async with self._session_factory() as session:
                self.policy = await RetentionService(session, self._bus).policy()

        except SQLAlchemyError:
            logger.warning('Cannot read the saved retention policy; history is not pruned', exc_info=True)

    def start(self) -> None:
        """
        Start the periodic task if it is not running.
        """

        if self._task is None:
            self._task = asyncio.create_task(self._loop(), name='proxy-retention')

    async def close(self) -> None:
        """
        Stop the periodic task.
        """

        if self._task is None:
            return

        self._task.cancel()

        await asyncio.gather(self._task, return_exceptions=True)

        self._task = None

    def settings(self) -> RetentionSettings:
        """
        Policy and last run.

        Returns:
            RetentionSettings.
        """

        return RetentionSettings(policy=self.policy, last_run=self.last_run)

    async def configure(self, policy: RetentionPolicy) -> RetentionSettings:
        """
        Save a new policy and restart the interval.

        Args:
            policy: Full replacement.

        Returns:
            Policy and last run.

        Raises:
            PermissionDeniedError: The change was requested by an agent.
        """

        async with self._session_factory() as session:
            self.policy = await RetentionService(session, self._bus).replace(policy)

        self._wake.set()

        return self.settings()

    async def run_once(self) -> RetentionRun:
        """
        Apply the saved policy to every vault now.

        Returns:
            The run's outcome, also kept as `last_run`.
        """

        limits = self.policy.limits()
        deleted = 0
        size = 0
        vaults = 0
        error: Optional[str] = None

        async with self._session_factory() as session:
            vault_ids = await RetentionService(session, self._bus).vault_ids()

        for vault_id in vault_ids:
            try:
                async with self._session_factory() as session:
                    result = await RetentionService(session, self._bus).enforce(vault_id, limits)

            except SQLAlchemyError as failure:
                logger.exception('Retention failed for vault %d', vault_id)
                error = f'workspace {vault_id}: {failure.__class__.__name__}'

                continue

            vaults += 1
            deleted += result.deleted
            size += result.bytes

        self.last_run = RetentionRun(at=datetime.now(timezone.utc), vaults=vaults, deleted=deleted, bytes=size, error=error)

        if deleted:
            logger.info('Retention pruned %d flows (%d body bytes) in %d vaults', deleted, size, vaults)

        return self.last_run

    async def _loop(self) -> None:
        """
        Run the policy every interval while it is enabled.
        """

        while True:
            try:
                await asyncio.wait_for(self._wake.wait(), timeout=self.policy.interval_minutes * MINUTE)
                self._wake.clear()

                continue

            except asyncio.TimeoutError:
                pass

            if not self.policy.enabled or self.policy.unlimited:
                continue

            try:
                await self.run_once()

            except Exception:
                logger.exception('Scheduled retention run failed')
