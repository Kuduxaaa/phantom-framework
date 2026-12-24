"""
The Bridge handshake: version negotiation and agent identity.

`hello` registers the client as an agent of its token, keyed by the
client name (like MCP's `initialize`): what it says about itself is
stored as declared; what it may do comes from the token. It marks the
agent connected and answers with the grants, the
server capabilities and the head of the event log.
"""

from typing import Optional

from app.core.agents.permissions import Action, GrantSet
from app.core.agents.principal import Principal
from app.core.bridge.protocol import PROTOCOL_VERSIONS, SERVER_CAPABILITIES
from app.core.exceptions import PermissionDeniedError, UnsupportedProtocolError
from app.repositories import AgentTokenRepository
from app.schemas.bridge import Hello, HelloRead
from app.services.agents.access import AGENT_EVENT
from app.services.agents.auth_service import AgentAuthService
from app.services.agents.status import utc_now
from app.services.bridge.access import is_user
from app.services.bridge.authorization import BridgeWithdrawal


class HelloService(BridgeWithdrawal):
    """
    The handshake.
    """

    async def hello(self, principal: Optional[Principal], payload: Hello, address: Optional[str]) -> HelloRead:
        """
        Negotiate the protocol and register the agent.

        Raises:
            PermissionDeniedError: Called without a token, or without
                `bridge.read`.
            UnsupportedProtocolError: Unknown protocol version (426).
        """

        if is_user(principal) or principal.token_id is None:
            raise PermissionDeniedError('hello is for agents: send Authorization: Bearer phm_pat_…', details={'reason': 'agent_identity'})

        self.check(principal, Action.READ)

        if payload.protocol not in PROTOCOL_VERSIONS:
            raise UnsupportedProtocolError(
                f'Protocol {payload.protocol} is not supported',
                details = {'supported': list(PROTOCOL_VERSIONS)},
            )

        token = await AgentTokenRepository(self.session).get(principal.token_id)
        name = payload.client.name[:160]
        auth = AgentAuthService(self.session, self.bus, self.runtime)
        agent = await self.agents.keyed(token.id, name) or await auth.new_agent(token, name, {'name': name})
        previous = agent.status

        await self.agents.update(agent, {
            'implementation':         name,
            'implementation_version': payload.client.version,
            'connection_type':        'bridge',
            'protocol_version':       f'bridge/{payload.protocol}',
            'declared_capabilities':  {'bridge': [str(item)[:40] for item in payload.capabilities]},
            'status':                 'connected',
            'last_seen_at':           utc_now(),
            'last_ip':                address,
            'disconnected_at':        None,
        })

        await self.agent_status(agent.id, agent.public_id, 'connected')

        head = await self.events.head()
        oldest = await self.events.oldest()

        await self.commit_and_publish()

        if previous != 'connected':
            await self.announce(AGENT_EVENT, {'id': agent.public_id, 'action': 'connected'})

        settings = self.runtime.settings

        return HelloRead(
            agent_id            = agent.public_id,
            protocol            = payload.protocol,
            granted             = GrantSet.parse(token.grants or {}).to_json(),
            server_capabilities = list(SERVER_CAPABILITIES),
            resume_after        = head,
            oldest_event_id     = oldest,
            heartbeat_seconds   = settings.BRIDGE_HEARTBEAT_SECONDS,
            lease_seconds       = settings.BRIDGE_LEASE_SECONDS,
        )
