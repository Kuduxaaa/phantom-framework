"""
Engagement rules of a workspace and the gate's decisions
(`docs/design/engagement-safety.md`).

Reading needs the workspace's metadata grant. Changing the rules is the
user's alone: an agent could otherwise widen when and how much it may
test. Every change bumps the workspace's policy version, recorded with every
decision after it.
"""

from typing import List, Optional

from sqlalchemy import select

from app.core.agents.context import require
from app.core.agents.permissions import Action, Resource
from app.core.engagement import rules_from
from app.models import AuthorizationDecision
from app.runtime.engagement import EngagementRuntime
from app.schemas.engagement import DecisionRead, EngagementInput, EngagementRead
from app.services.agents.access import refuse_agents
from app.services.base import BaseService
from app.services.workspace_service import WorkspaceService


EVENT = 'engagement.updated'

MAX_DECISIONS = 500


class EngagementService(BaseService):
    """
    Read and change engagement rules; list decisions.
    """

    def __init__(self, session, bus, runtime: EngagementRuntime):
        super().__init__(session, bus)

        self.runtime = runtime
        self.workspace = WorkspaceService(session, bus)

    async def read(self) -> EngagementRead:
        """
        The rules with today's usage and the decision right now.
        """

        require(Resource.ENGAGEMENT, Action.READ)

        workspace = await self.workspace.get()
        rules = rules_from(workspace.engagement)

        await self.runtime.prime(rules)

        used = self.runtime.used(rules)
        refused = self.runtime.refusal(rules)

        return EngagementRead(
            **rules.to_json(),
            policy_version = workspace.policy_version or 1,
            today          = {'day': rules.day(self.runtime.now()), 'used': used, 'remaining': max(rules.daily_budget - used, 0) if rules.daily_budget else None},
            refused_now    = {'code': refused.code, 'message': refused.message} if refused else None,
        )

    async def update(self, payload: EngagementInput) -> EngagementRead:
        """
        Replace the rules (user only).

        Raises:
            PermissionDeniedError: Called on an agent's behalf.
            InvalidValueError: Malformed rules (unknown zone, end before start).
        """

        refuse_agents('engagement.update')

        workspace = await self.workspace.get()
        rules = rules_from(payload.model_dump(mode='json'))

        await self.workspace.settings.update(workspace, {'engagement': rules.to_json(), 'policy_version': (workspace.policy_version or 1) + 1})
        await self.commit()

        result = await self.read()

        await self.announce(EVENT, {'engagement': result.model_dump(mode='json')})

        return result

    async def decisions(self, outcome: Optional[str] = None, limit: int = 100) -> List[DecisionRead]:
        """
        The newest decisions of a workspace, optionally only one outcome.
        """

        require(Resource.ENGAGEMENT, Action.READ)

        await self.workspace.get()

        query = select(AuthorizationDecision)

        if outcome in ('allowed', 'refused'):
            query = query.where(AuthorizationDecision.outcome == outcome)

        rows = (await self.session.execute(query.order_by(AuthorizationDecision.id.desc()).limit(max(1, min(limit, MAX_DECISIONS))))).scalars().all()

        return [DecisionRead.model_validate(row) for row in rows]
