"""
History retention (`proxy.retention`), pruning and storage statistics.

One policy is saved. A prune deletes flows and their annotations in one
transaction and announces `proxy.pruned {deleted, bytes}` when
it deleted something.

Agents may preview a prune (`dry_run`); running one needs the
`http_evidence.delete` grant on the workspace. The policy itself is a
privacy setting only the user changes, like the redaction policies.
"""

from datetime import datetime, timezone
from typing import Callable, Dict, Optional

from pydantic import ValidationError
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.agents.context import require
from app.core.agents.permissions import Action, Resource
from app.core.capture.limits import RETENTION_SETTING
from app.core.events import EventBus
from app.core.exceptions import PermissionDeniedError
from app.core.redaction.channel import in_agent_call
from app.repositories import FlowRetentionRepository, WsSessionRepository
from app.schemas.retention import FlowStats, PruneRequest, PruneResult, RetentionLimits, RetentionPolicy
from app.services.base import BaseService
from app.services.capture.prune_plan import plan_prune
from app.services.setting_service import SettingService
from app.services.workspace_service import WorkspaceService
from app.utils.logger import logger


PRUNED_EVENT = 'proxy.pruned'

SkipCounters = Callable[[int], Dict[str, int]]


class RetentionService(BaseService):
    """
    Retention policy, prune and statistics use cases.
    """

    def __init__(self, session: AsyncSession, bus: EventBus, skipped: Optional[SkipCounters] = None):
        super().__init__(session, bus)

        self.workspace = WorkspaceService(session, bus)
        self._skipped = skipped or (lambda : {})

    @property
    def flows(self) -> FlowRetentionRepository:
        """
        Retention repository bound to this unit of work.
        """

        return FlowRetentionRepository(self.session)

    @property
    def settings(self) -> SettingService:
        """
        Setting service bound to this unit of work.
        """

        return SettingService(self.session, self.bus)

    async def policy(self) -> RetentionPolicy:
        """
        The saved policy.

        Returns:
            Policy from `proxy.retention`; the default (disabled, no
            limits) when unset or no longer valid.
        """

        value = await self.settings.get(RETENTION_SETTING)

        if value is None:
            return RetentionPolicy()

        try:
            return RetentionPolicy.model_validate(value)

        except ValidationError:
            logger.warning('Ignoring saved retention policy that no longer validates')

            return RetentionPolicy()

    async def replace(self, policy: RetentionPolicy) -> RetentionPolicy:
        """
        Save a new policy.

        Args:
            policy: Full replacement.

        Returns:
            The saved policy.

        Raises:
            PermissionDeniedError: The change was requested by an agent.
        """

        if in_agent_call():
            raise PermissionDeniedError(
                'The retention policy can only be changed by the user',
                details = {'setting': RETENTION_SETTING},
            )

        await self.settings.set(RETENTION_SETTING, policy.model_dump(mode='json'))

        return policy

    async def prune(self, request: PruneRequest) -> PruneResult:
        """
        Apply retention limits now, or preview them.

        Args:
            request: Dry run flag and limits (the saved ones when omitted).

        Returns:
            What was deleted, or would be.

            PermissionDeniedError: An agent without `http_evidence.delete`
                asked for a real prune (a preview needs no grant here).
        """

        if not request.dry_run:
            require(Resource.HTTP_EVIDENCE, Action.DELETE)

        limits = request.limits or (await self.policy()).limits()

        return await self.enforce(limits, request.dry_run)

    async def enforce(self, limits: RetentionLimits, dry_run: bool = False) -> PruneResult:
        """
        Apply limits to a workspace known to exist (scheduled runs).

        Args:
            limits: Limits to apply.
            dry_run: Count only.

        Returns:
            What was deleted, or would be.
        """

        plan = await plan_prune(self.flows, limits, datetime.now(timezone.utc))
        kept = 0 if limits.include_annotated else await self.flows.annotated()
        deleted = plan.deleted

        if not dry_run and plan.deleted:
            deleted = await self.flows.delete_matching(plan.match.doomed())
            await self.commit()

            await self.announce(PRUNED_EVENT, {'deleted': deleted, 'bytes': plan.bytes})

        return PruneResult(
            dry_run         = dry_run,
            deleted         = deleted,
            bytes           = plan.bytes,
            by_reason       = plan.by_reason,
            annotated_kept  = kept,
            remaining_flows = plan.total_flows - deleted,
            remaining_bytes = plan.total_bytes - plan.bytes,
            limits          = limits,
        )

    async def stats(self) -> FlowStats:
        """
        Storage statistics of a workspace's history.

        Returns:
            FlowStats.

        """

        flows, request_bytes, response_bytes, oldest, newest = await self.flows.totals()
        sessions = WsSessionRepository(self.session)
        frame_bytes = await sessions.stored_bytes()
        skipped = self._skipped()

        return FlowStats(
            flows               = flows,
            body_bytes          = request_bytes + response_bytes + frame_bytes,
            request_body_bytes  = request_bytes,
            response_body_bytes = response_bytes,
            frame_bytes         = frame_bytes,
            websocket_sessions  = await sessions.count_all(),
            oldest_at           = oldest,
            newest_at           = newest,
            by_source           = await self.flows.by_source(),
            annotated           = await self.flows.annotated(),
            skipped_by_filter   = sum(skipped.values()),
            skipped_by_reason   = dict(skipped),
        )

