"""
Shared plumbing of the agent services: repositories, the user-only
guard, lookups and API representations.
"""

from typing import Dict, List, Optional

from sqlalchemy.ext.asyncio import AsyncSession

from app.core.agents.permissions import GrantSet
from app.core.agents.presets import matching_preset
from app.core.agents.tokens import label
from app.core.clock import utc_now
from app.core.events import EventBus
from app.core.exceptions import NotFoundError, PermissionDeniedError
from app.core.redaction import in_agent_call
from app.models import Agent, AgentToken
from app.repositories import AgentAuditRepository, AgentRepository, AgentTokenRepository, AiProviderRepository
from app.runtime.agents import AgentRuntime
from app.schemas.connections import AgentRead, ProviderBrief, TokenRead
from app.services.agents.status import agent_status, token_status
from app.services.base import BaseService


TOKEN_EVENT = 'agent.token.updated'

REVOKED_EVENT = 'agent.token.revoked'

AGENT_EVENT = 'agent.updated'


def refuse_agents(operation: str) -> None:
    """
    Refuse connection management inside any agent call: an agent can
    never mint, widen, extend or revoke a token.

    Raises:
        PermissionDeniedError: Called on an agent's behalf.
    """

    if in_agent_call():
        raise PermissionDeniedError(
            'Tokens, grants and connections can only be managed by the user in the interface',
            details = {'operation': operation},
        )


class AgentAccess(BaseService):
    """
    Base of the agent services.

    Attributes:
        runtime: Agent runtime (pepper, mode, open streams).
    """

    def __init__(self, session: AsyncSession, bus: EventBus, runtime: AgentRuntime):
        super().__init__(session, bus)

        self.runtime = runtime

    @property
    def tokens(self) -> AgentTokenRepository:
        """
        Token repository.
        """

        return AgentTokenRepository(self.session)

    @property
    def agents(self) -> AgentRepository:
        """
        Agent repository.
        """

        return AgentRepository(self.session)

    @property
    def audit_rows(self) -> AgentAuditRepository:
        """
        Audit repository.
        """

        return AgentAuditRepository(self.session)

    async def token(self, token_id: int) -> AgentToken:
        """
        A personal access token by id (a provider's internal token is
        managed with its provider, never here).

        Raises:
            NotFoundError: It does not exist.
        """

        token = await self.tokens.get(token_id)

        if token is None or token.purpose != 'pat':
            raise NotFoundError('Token', token_id)

        return token

    async def agent(self, public_id: str) -> Agent:
        """
        An agent by public id.

        Raises:
            NotFoundError: It does not exist.
        """

        agent = await self.agents.by_public_id(public_id)

        if agent is None:
            raise NotFoundError('Agent', public_id)

        return agent

    async def token_reads(self, tokens: List[AgentToken]) -> List[TokenRead]:
        """
        API representations of tokens.
        """

        counts: Dict[int, int] = {}

        for agent in await self.agents.recent_first():
            counts[agent.token_id] = counts.get(agent.token_id, 0) + 1

        now = utc_now()

        return [
            TokenRead(
                id              = token.id,
                name            = token.name,
                description     = token.description,
                prefix          = label(token.lookup),
                status          = token_status(token, now),
                grants          = GrantSet.parse(token.grants or {}).to_json(),
                preset          = matching_preset(GrantSet.parse(token.grants or {})),
                created_at      = token.created_at,
                expires_at      = token.expires_at,
                last_used_at    = token.last_used_at,
                last_used_ip    = token.last_used_ip,
                revoked_at      = token.revoked_at,
                revoked_reason  = token.revoked_reason,
                rotated_from_id = token.rotated_from_id,
                agent_count     = counts.get(token.id, 0),
            )
            for token in tokens
        ]

    async def token_read(self, token: AgentToken) -> TokenRead:
        """
        API representation of one token.
        """

        return (await self.token_reads([token]))[0]

    async def agent_reads(self, agents: List[Agent], tokens: Optional[Dict[int, AgentToken]] = None) -> List[AgentRead]:
        """
        API representations of agents with their effective status.
        """

        tokens = tokens or {token.id: token for token in await self.tokens.newest_first(None)}
        now = utc_now()
        inactive = self.runtime.settings.AGENT_INACTIVE_SECONDS
        streams = self.runtime.streams
        providers = await self.providers_of(agents)

        return [
            AgentRead(
                id                     = agent.public_id,
                display_name           = agent.display_name,
                implementation         = agent.implementation,
                implementation_version = agent.implementation_version,
                connection_type        = agent.connection_type,
                protocol_version       = agent.protocol_version,
                declared_capabilities  = agent.declared_capabilities or {},
                granted                = GrantSet.parse(tokens[agent.token_id].grants or {}).to_json(),
                status                 = agent_status(agent, tokens[agent.token_id], now, inactive),
                token_id               = agent.token_id,
                token_name             = tokens[agent.token_id].name,
                token_prefix           = label(tokens[agent.token_id].lookup),
                token_expires_at       = tokens[agent.token_id].expires_at,
                first_seen_at          = agent.first_seen_at,
                last_seen_at           = agent.last_seen_at,
                last_ip                = agent.last_ip,
                open_streams           = streams.count_of(agent_id=agent.id),
                provider               = providers.get(agent.id),
            )
            for agent in agents
            if agent.token_id in tokens
        ]

    async def providers_of(self, agents: List[Agent]) -> Dict[int, ProviderBrief]:
        """
        The provider behind each provider agent.
        """

        if not any(agent.connection_type == 'provider' for agent in agents):
            return {}

        return {
            row.agent_id: ProviderBrief(id=row.id, kind=row.kind, model=row.model, mode=row.mode)
            for row in await AiProviderRepository(self.session).ordered()
            if row.agent_id is not None
        }
