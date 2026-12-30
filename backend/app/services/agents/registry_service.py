"""
Agent registry use cases for the interface: list, rename, disconnect,
and the connection status shown on the Overview.

Disconnecting marks the agent disconnected, closes its open listen and
Bridge streams and stops its Bridge work (`app.services.bridge.authorization`);
it does not revoke anything. The agent's next request, if its
token is still valid, connects it again; to keep it out, revoke the token.
"""

from datetime import timedelta
from typing import List

from sqlalchemy import func, select

from app.core.clock import utc_now
from app.models import AgentApproval, AgentAudit
from app.schemas.connections import AgentRead, AgentRename, ConnectionsStatus
from app.services.agents.access import AGENT_EVENT, AgentAccess, refuse_agents
from app.services.agents.status import token_status
from app.services.bridge.authorization import BridgeWithdrawal


ONLINE = ('connecting', 'connected', 'degraded')


class AgentRegistryService(AgentAccess):
    """
    Agent registry use cases.
    """

    async def list(self) -> List[AgentRead]:
        """
        Every agent, most recently seen first.
        """

        return await self.agent_reads(await self.agents.recent_first())

    async def get(self, public_id: str) -> AgentRead:
        """
        One agent.
        """

        return (await self.agent_reads([await self.agent(public_id)]))[0]

    async def rename(self, public_id: str, payload: AgentRename) -> AgentRead:
        """
        Change an agent's display name.
        """

        refuse_agents('agent.rename')

        agent = await self.agent(public_id)

        await self.agents.update(agent, {'display_name': payload.display_name.strip()})
        await self.commit()
        await self.announce(AGENT_EVENT, {'id': agent.public_id, 'action': 'renamed'})

        return await self.get(public_id)

    async def disconnect(self, public_id: str) -> AgentRead:
        """
        Mark an agent disconnected and close its open streams.
        """

        refuse_agents('agent.disconnect')

        agent = await self.agent(public_id)

        await self.agents.update(agent, {'status': 'disconnected', 'disconnected_at': utc_now()})

        self.session.add(AgentAudit(
            actor       = 'user',
            agent_id    = agent.id,
            token_id    = agent.token_id,
            transport   = 'rest',
            operation   = 'agent.disconnect',
            outcome     = 'ok',
            object_refs = {'agent_id': agent.public_id},
        ))

        bridge = BridgeWithdrawal(self.session, self.bus, self.runtime)

        await bridge.withdraw([agent.id])
        await bridge.agent_status(agent.id, agent.public_id, 'disconnected')
        await self.commit()
        await bridge.publish()

        self.runtime.streams.close(agent_id=agent.id, reason='disconnected')

        await self.announce(AGENT_EVENT, {'id': agent.public_id, 'action': 'disconnected'})

        return await self.get(public_id)

    async def status(self) -> ConnectionsStatus:
        """
        Counts and the authentication mode for the Overview.
        """

        tokens = await self.tokens.newest_first()
        agents = await self.list()
        now = utc_now()
        since = now - timedelta(hours=24)
        prefix = self.runtime.settings.API_V1_PREFIX

        recent = (await self.session.execute(
            select(func.count()).select_from(AgentAudit).where(AgentAudit.created_at >= since, AgentAudit.actor != 'user')
        )).scalar_one()

        pending = (await self.session.execute(
            select(func.count()).select_from(AgentApproval).where(AgentApproval.state == 'pending')
        )).scalar_one()

        return ConnectionsStatus(
            auth_mode         = self.runtime.settings.MCP_AUTH,
            dev_mode          = self.runtime.dev_mode,
            mcp_paths         = ['/mcp', f'{prefix}/mcp'],
            tokens_active     = sum(1 for token in tokens if token_status(token, now) == 'active'),
            tokens_total      = len(tokens),
            agents_total      = len(agents),
            agents_online     = sum(1 for agent in agents if agent.status in ONLINE),
            open_streams      = self.runtime.streams.count(),
            audit_last_24h    = int(recent),
            approvals_pending = int(pending),
        )
