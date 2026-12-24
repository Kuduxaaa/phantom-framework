"""
Personal access token use cases: list, create, change, rotate, revoke.

User-only: every use case refuses inside an agent call, and the router
refuses requests that carry a bearer token or MCP headers. The plaintext
of a token is returned by `create` and `rotate` only, once.

Changing a token's grants, rotating and revoking it close its
open listen and Bridge streams and stop its agents' Bridge work (open
tasks cancelled, pending approvals expired, queued messages failed:
`app.services.bridge.authorization`); every other request
re-authenticates, so the change applies to the very next request.
"""

from typing import Any, Dict, List

from app.core.agents.permissions import GrantSet
from app.core.agents.tokens import issue
from app.models import AgentToken
from app.schemas.connections import TokenCreate, TokenIssued, TokenRead, TokenUpdate
from app.services.agents.access import REVOKED_EVENT, TOKEN_EVENT, refuse_agents
from app.services.agents.status import utc_now
from app.services.agents.token_checks import TokenChecks
from app.services.bridge.authorization import BridgeWithdrawal


class TokenService(TokenChecks):
    """
    Token use cases.
    """

    async def list(self) -> List[TokenRead]:
        """
        Every token, active ones first, newest first.
        """

        return await self.token_reads(await self.tokens.newest_first())

    async def get(self, token_id: int) -> TokenRead:
        """
        One token.
        """

        return await self.token_read(await self.token(token_id))

    async def create(self, payload: TokenCreate) -> TokenIssued:
        """
        Issue a token.

        Raises:
            PermissionDeniedError: Called on an agent's behalf.
            InvalidValueError: Unknown preset or grant; an expiry in the
                past.
        """

        refuse_agents('token.create')

        grants = self.grants_of(payload.grants, payload.preset)
        issued = issue(self.runtime.pepper())

        token = await self.tokens.add(AgentToken(
            name        = payload.name.strip(),
            description = (payload.description or '').strip() or None,
            lookup      = issued.lookup,
            digest      = issued.digest,
            grants      = grants.to_json(),
            expires_at  = self.checked_expiry(payload.expires_at),
        ))

        await self.audit_user('token.create', token.id)
        await self.commit()
        await self.announce(TOKEN_EVENT, {'id': token.id, 'action': 'created'})

        return TokenIssued(token=await self.token_read(token), plaintext=issued.plaintext)

    async def update(self, token_id: int, payload: TokenUpdate) -> TokenRead:
        """
        Change a token's name, description, grants or expiry.

        Raises:
            InvalidStateError: The token is revoked.
        """

        refuse_agents('token.update')

        token = await self.live(token_id)
        fields = payload.model_fields_set
        changes: Dict[str, Any] = {}

        if 'name' in fields and payload.name is not None:
            changes['name'] = payload.name.strip()

        if 'description' in fields:
            changes['description'] = (payload.description or '').strip() or None

        if 'grants' in fields and payload.grants is not None:
            changes['grants'] = GrantSet.parse(payload.grants).to_json()

        if 'expires_at' in fields:
            changes['expires_at'] = self.checked_expiry(payload.expires_at)

        access_changed = 'grants' in changes

        await self.tokens.update(token, changes)
        await self.audit_user('token.update', token.id)

        bridge = await self.withdrawn(token.id) if access_changed else None

        await self.commit()

        if bridge is not None:
            await bridge.publish()

        if access_changed:
            self.runtime.streams.close(token_id=token.id, reason='authorization_changed')

        await self.announce(TOKEN_EVENT, {'id': token.id, 'action': 'updated'})

        return await self.token_read(token)

    async def rotate(self, token_id: int) -> TokenIssued:
        """
        Issue a new secret with the same settings and revoke the old one
        at once. The token's agents move to the new token.

        Raises:
            InvalidStateError: The token is revoked.
        """

        refuse_agents('token.rotate')

        old = await self.live(token_id)
        issued = issue(self.runtime.pepper())

        token = await self.tokens.add(AgentToken(
            name            = old.name,
            description     = old.description,
            lookup          = issued.lookup,
            digest          = issued.digest,
            grants          = old.grants,
            expires_at      = old.expires_at,
            rotated_from_id = old.id,
        ))

        await self.tokens.update(old, {'revoked_at': utc_now(), 'revoked_reason': 'rotated'})

        bridge = await self.withdrawn(old.id)

        for agent in await self.agents.of_token(old.id):
            await self.agents.update(agent, {'token_id': token.id})

        await self.audit_user('token.rotate', token.id, {'rotated_from': old.id})
        await self.commit()
        await bridge.publish()

        self.runtime.streams.close(token_id=old.id, reason='token_rotated')

        await self.announce(REVOKED_EVENT, {'id': old.id, 'reason': 'rotated'})
        await self.announce(TOKEN_EVENT, {'id': token.id, 'action': 'rotated', 'rotated_from': old.id})

        return TokenIssued(token=await self.token_read(token), plaintext=issued.plaintext)

    async def revoke(self, token_id: int) -> TokenRead:
        """
        Revoke a token immediately; revoking twice changes nothing.
        """

        refuse_agents('token.revoke')

        token = await self.token(token_id)

        if token.revoked_at is None:
            await self.tokens.update(token, {'revoked_at': utc_now(), 'revoked_reason': 'user'})
            await self.audit_user('token.revoke', token.id)

            bridge = await self.withdrawn(token.id)

            await self.commit()
            await bridge.publish()

        self.runtime.streams.close(token_id=token.id, reason='token_revoked')

        await self.announce(REVOKED_EVENT, {'id': token.id, 'reason': token.revoked_reason})

        return await self.token_read(token)

    async def withdrawn(self, token_id: int) -> BridgeWithdrawal:
        """
        Stop the Bridge work of a token's agents in the current
        transaction; publish the result after the commit.
        """

        bridge = BridgeWithdrawal(self.session, self.bus, self.runtime)

        await bridge.withdraw([agent.id for agent in await self.agents.of_token(token_id)])

        return bridge
