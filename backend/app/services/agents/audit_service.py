"""
The agent audit trail: recording operations and reading them back.

A row says who (actor, agent, token), where (workspace), what (operation,
resource, action, object ids) and the outcome (`ok`, `denied`, `error`
with its code). Arguments, content and credentials are never recorded.
The trail is bounded: every `PRUNE_EVERY` rows, rows beyond the newest
`KEEP_ROWS` and rows older than `KEEP_DAYS` are deleted.
"""

from datetime import timedelta
from typing import Any, Dict, Optional

from app.core.agents.principal import Principal
from app.core.clock import utc_now
from app.models import AgentAudit
from app.repositories import AuditFilter
from app.services.agents.audit_seals import AuditSeals
from app.schemas.connections import AuditPage, AuditRead
from app.services.agents.access import AgentAccess


KEEP_ROWS = 20_000

KEEP_DAYS = 90

PRUNE_EVERY = 200


class AuditService(AgentAccess):
    """
    Audit use cases.
    """

    async def record(
        self,
        principal:  Optional[Principal],
        operation:  str,
        outcome:    str,
        resource:   Optional[str] = None,
        action:     Optional[str] = None,
        error_code: Optional[str] = None,
        refs:       Optional[Dict[str, Any]] = None,
    ) -> AgentAudit:
        """
        Record one operation and commit, in this service's own session.

        Args:
            principal: Who acted; None for the user.
            operation: Tool name, resource URI template or management
                operation (`token.create`, ...).
            outcome: `ok`, `denied` or `error`.
            resource: Resource of the requirement.
            action: Action of the requirement.
            error_code: Error code when the outcome is not `ok`.
            refs: Ids of the objects involved.

        Returns:
            The stored row.
        """

        row = await self.audit_rows.add(AgentAudit(
            actor       = principal.kind.value if principal is not None else 'user',
            agent_id    = principal.agent_id if principal is not None else None,
            token_id    = principal.token_id if principal is not None else None,
            transport   = principal.transport if principal is not None else 'rest',
            operation   = operation[:64],
            resource    = resource,
            action      = action,
            outcome     = outcome,
            error_code  = (error_code or None) and error_code[:48],
            object_refs = refs or None,
        ))

        if principal is not None and principal.agent_id is not None:
            await self.count_failure(principal.agent_id, outcome != 'ok')

        if row.id % PRUNE_EVERY == 0:
            await AuditSeals(self.session).prune(KEEP_ROWS, utc_now() - timedelta(days=KEEP_DAYS))

        await self.commit()

        return row

    async def count_failure(self, agent_id: int, failed: bool) -> None:
        """
        Track consecutive failures of an agent (`degraded` status).
        """

        agent = await self.agents.get(agent_id)

        if agent is None:
            return

        failures = (agent.consecutive_failures or 0) + 1 if failed else 0

        if failures != agent.consecutive_failures:
            await self.agents.update(agent, {'consecutive_failures': failures})

    async def page(self, where: AuditFilter) -> AuditPage:
        """
        Audit rows, newest first.

        Args:
            where: Filters and page position.

        Returns:
            The page and the id to continue from.
        """

        rows = await self.audit_rows.page(where)
        more = len(rows) > where.limit
        rows = rows[:where.limit]
        agents = {agent.id: agent for agent in await self.agents.recent_first()}

        items = [
            AuditRead(
                id          = row.id,
                at          = row.created_at,
                actor       = row.actor,
                agent_id    = agents[row.agent_id].public_id if row.agent_id in agents else None,
                agent_name  = agents[row.agent_id].display_name if row.agent_id in agents else None,
                token_id    = row.token_id,
                transport   = row.transport,
                operation   = row.operation,
                resource    = row.resource,
                action      = row.action,
                outcome     = row.outcome,
                error_code  = row.error_code,
                object_refs = row.object_refs,
            )
            for row in rows
        ]

        return AuditPage(items=items, next_before=rows[-1].id if more and rows else None)
