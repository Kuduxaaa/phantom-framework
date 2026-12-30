"""
Authenticating MCP requests and keeping the agent registry current.

`authenticate` turns a bearer credential into a `Principal`: the token's
grants and workspace, read from the database on every request, so a change
or a revocation applies to the very next request. `identify` attributes
the request to a registry agent: `initialize` records what the client
declared (name, version, protocol, capabilities) and marks it
`connecting`; any later request marks it `connected`. Agents are keyed by
token and client name, never by an `actor` field a client sends.
"""

import json
import secrets

from datetime import timedelta
from typing import Any, Mapping, Optional, Tuple

from sqlalchemy.exc import IntegrityError

from app.core.agents.permissions import GrantSet
from app.core.agents.principal import Principal, PrincipalKind
from app.core.agents.tokens import LOOKUP_ALPHABET, label, parse, verify
from app.core.clock import aware, utc_now
from app.core.exceptions import AuthenticationError
from app.models import Agent, AgentAudit, AgentToken
from app.services.agents.access import AGENT_EVENT, AgentAccess
from app.services.agents.status import token_status


TOUCH_SECONDS = 15

DECLARED_LIMIT = 4000

DUMMY_SECRET = 'x' * 43


def declared(capabilities: Any) -> dict:
    """
    What a client declared, bounded: the full object when small, else
    only its top-level keys.
    """

    if not isinstance(capabilities, dict):
        return {}

    if len(json.dumps(capabilities, default=str)) <= DECLARED_LIMIT:
        return capabilities

    return {key: True for key in list(capabilities)[:50]}


class AgentAuthService(AgentAccess):
    """
    Authentication and agent identity of MCP requests.
    """

    async def authenticate(self, credential: Optional[str], address: Optional[str]) -> Principal:
        """
        Verify a bearer credential.

        Args:
            credential: Token from `Authorization: Bearer`, or None.
            address: Client address, recorded as last used.

        Returns:
            The token's principal, attributed to its latest agent.

        Raises:
            AuthenticationError: Missing (`unauthenticated`), unknown or
                malformed (`invalid_token`), `token_expired` or
                `token_revoked`.
        """

        if not credential:
            raise AuthenticationError('MCP requires a token: Authorization: Bearer phm_pat_…')

        presented = parse(credential)
        token = await self.tokens.by_lookup(presented.lookup) if presented is not None else None
        valid = verify(self.runtime.pepper(), token.digest if token is not None else None, presented.secret if presented else DUMMY_SECRET)

        if not valid or token is None:
            raise AuthenticationError('The token is not valid', code='invalid_token')

        state = token_status(token, utc_now())

        if state != 'active':
            await self.refused(token, f'token_{state}')

            raise AuthenticationError(f'The token is {state}', code=f'token_{state}', details={'token': label(token.lookup)})

        await self.touch_token(token, address)

        agent = await self.agents.latest_of(token.id)

        await self.commit()

        return Principal(
            kind        = PrincipalKind.AGENT,
            grants      = GrantSet.parse(token.grants or {}),
            agent_id    = agent.id if agent is not None else None,
            token_id    = token.id,
            token_label = label(token.lookup),
            transport   = 'mcp',
        )

    async def identify(self, principal: Principal, method: str, params: Optional[Mapping[str, Any]], address: Optional[str]) -> Principal:
        """
        Attribute a request to a registry agent and record its activity.

        Args:
            principal: Authenticated principal.
            method: JSON-RPC method.
            params: Raw request parameters.
            address: Client address.

        Returns:
            The principal with its agent id.
        """

        if principal.token_id is None:
            return principal

        token = await self.tokens.get(principal.token_id)

        if method == 'initialize':
            agent, changed = await self.initialized(token, params or {}, address)
        else:
            agent, changed = await self.active(token, principal.agent_id, address)

        await self.commit()

        if changed:
            await self.announce(AGENT_EVENT, {'id': agent.public_id, 'action': agent.status})

        return principal.with_agent(agent.id)

    async def initialized(self, token: AgentToken, params: Mapping[str, Any], address: Optional[str]) -> Tuple[Agent, bool]:
        """
        Record an `initialize`: the client's declared identity.

        Returns:
            The agent, and whether its status changed.
        """

        info = params.get('clientInfo') if isinstance(params.get('clientInfo'), dict) else {}
        name = str(info.get('name') or '')[:160]
        now = utc_now()

        agent = await self.agents.keyed(token.id, name) or await self.new_agent(token, name, info)
        previous = agent.status

        await self.agents.update(agent, {
            'implementation':         name or None,
            'implementation_version': str(info.get('version') or '')[:64] or None,
            'protocol_version':       str(params.get('protocolVersion') or '')[:32] or None,
            'declared_capabilities':  declared(params.get('capabilities')),
            'status':                 'connecting',
            'last_seen_at':           now,
            'last_ip':                address,
            'disconnected_at':        None,
        })

        self.session.add(AgentAudit(
            actor     = 'agent',
            agent_id  = agent.id,
            token_id  = token.id,
            transport = 'mcp',
            operation = 'initialize',
            outcome   = 'ok',
        ))

        return agent, previous != 'connecting'

    async def active(self, token: AgentToken, agent_id: Optional[int], address: Optional[str]) -> Tuple[Agent, bool]:
        """
        Record a request after `initialize`: the agent is connected.

        Returns:
            The agent, and whether its status changed.
        """

        agent = await self.agents.get(agent_id) if agent_id is not None else None
        agent = agent or await self.agents.keyed(token.id, '') or await self.new_agent(token, '', {})
        now = utc_now()
        seen = aware(agent.last_seen_at)
        previous = agent.status

        stale = seen is None or now - seen > timedelta(seconds=TOUCH_SECONDS)

        if previous != 'connected' or stale or agent.last_ip != address:
            await self.agents.update(agent, {'status': 'connected', 'last_seen_at': now, 'last_ip': address, 'disconnected_at': None})

        return agent, previous != 'connected'

    async def new_agent(self, token: AgentToken, name: str, info: Mapping[str, Any]) -> Agent:
        """
        Register an agent for a token and client name; when a concurrent
        request registered it first, that agent is returned.
        """

        title = str(info.get('title') or name or token.name)[:120]

        try:
            async with self.session.begin_nested():
                return await self.agents.add(Agent(
                    public_id     = self.public_id(),
                    token_id      = token.id,
                    client_key    = name,
                    display_name  = title,
                    first_seen_at = utc_now(),
                ))

        except IntegrityError:
            return await self.agents.keyed(token.id, name)

    @staticmethod
    def public_id() -> str:
        """
        A new public agent id, `agt_` and 16 random base32 characters.
        """

        return 'agt_' + ''.join(secrets.choice(LOOKUP_ALPHABET) for _ in range(16))

    async def touch_token(self, token: AgentToken, address: Optional[str]) -> None:
        """
        Record use of a token, at most every few seconds per address.
        """

        now = utc_now()
        used = aware(token.last_used_at)

        if used is None or now - used > timedelta(seconds=TOUCH_SECONDS) or token.last_used_ip != address:
            await self.tokens.update(token, {'last_used_at': now, 'last_used_ip': address})

    async def refused(self, token: AgentToken, code: str) -> None:
        """
        Audit a request refused for an expired or revoked token.
        """

        self.session.add(AgentAudit(
            actor      = 'agent',
            token_id   = token.id,
            transport  = 'mcp',
            operation  = 'authenticate',
            outcome    = 'denied',
            error_code = code,
        ))

        await self.commit()
