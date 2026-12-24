"""
Engagement tools: the workspace's rules and the gate's decisions, read only
(`docs/design/engagement-safety.md`). Changing the rules is the user's.
"""

from typing import Annotated, Any, Dict, Literal, Optional

from pydantic import Field

from app.core.agents.permissions import Action, Resource
from app.mcp.toolkit import Toolkit


def register(toolkit: Toolkit) -> None:
    """
    Register the engagement tools.

    Args:
        toolkit: Tool registry bound to the runtime.
    """

    @toolkit.tool('engagement_get', requires=(Resource.ENGAGEMENT, Action.READ), read_only=True)
    async def engagement_get() -> Dict[str, Any]:
        """
        The workspace's engagement rules: whether active testing is allowed, the testing windows and dates in their time zone, the daily request budget with today's count, and whether active work would be refused right now (refused_now). Check this before planning scans, attacks or sends; a refused send fails with "engagement_refused".

        Returns:
            {active_testing, windows, timezone, starts_on, ends_on,
            daily_budget, policy_version, today: {day, used, remaining},
            refused_now: {code, message} | null}.
        """

        async with toolkit.services() as services:
            return (await services.engagement.read()).model_dump(mode='json')

    @toolkit.tool('engagement_decisions', requires=(Resource.ENGAGEMENT, Action.READ), read_only=True)
    async def engagement_decisions(
        outcome:  Annotated[Optional[Literal['allowed', 'refused']], Field(description='Only allowed or only refused decisions.')] = None,
        limit:    Annotated[int, Field(ge=1, le=500)] = 50,
    ) -> Dict[str, Any]:
        """
        The newest decisions of the engagement gate for the workspace: who asked (user or agent), which operation (scan, attack, repeater, replay), the host, the policy version and the outcome with its reason.

        Returns:
            {decisions: [{id, created_at, actor, agent_id, operation, host,
            policy_version, outcome, reason, message}]}.
        """

        async with toolkit.services() as services:
            rows = await services.engagement.decisions(outcome, limit)

        return {'decisions': [row.model_dump(mode='json') for row in rows]}
