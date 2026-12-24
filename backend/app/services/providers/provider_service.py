"""
Provider use cases: list, create, change, remove (user only).

Creating a provider registers its agent (`connection_type = 'provider'`)
and the internal token that holds its grants (read only;
each turn is narrowed to its conversation's workspace). The token is never
issued: its secret is discarded at once and `purpose = 'provider'` keeps
it out of authentication and the token list.

Disabling or removing a provider stops its work like revoking a token:
running turns are cancelled, open tasks cancelled, pending approvals
expired, queued messages failed (`app.services.bridge.authorization`).
"""

import secrets as random

from typing import Any, Dict, List

from app.agents.providers import preset_of
from app.core.agents.presets import READ_ONLY
from app.core.agents.tokens import LOOKUP_ALPHABET, issue
from app.core.exceptions import InvalidValueError
from app.models import Agent, AgentAudit, AgentToken, AiProvider
from app.schemas.providers import ProviderCreate, ProviderRead, ProviderUpdate
from app.services.agents import AGENT_EVENT, refuse_agents
from app.services.agents.status import utc_now
from app.services.bridge.authorization import BridgeWithdrawal
from app.services.providers.access import PROVIDER_EVENT, ProviderAccess
from app.services.providers.secrets import hint
from app.services.providers.validation import Authorised, checked_endpoint


OPTIONAL = ('context_limit', 'price_input_per_mtok', 'price_output_per_mtok', 'budget_conversation_tokens', 'budget_daily_tokens', 'model')

REQUIRED = ('max_output_tokens', 'timeout_seconds')


class ProviderService(ProviderAccess):
    """
    Provider configuration use cases.
    """

    async def list(self) -> List[ProviderRead]:
        """
        Every provider, oldest first.
        """

        return [await self.read(row) for row in await self.providers.ordered()]

    async def get(self, provider_id: int) -> ProviderRead:
        """
        One provider.
        """

        return await self.read(await self.provider(provider_id))

    async def create(self, payload: ProviderCreate) -> ProviderRead:
        """
        Configure a provider.

        Raises:
            PermissionDeniedError: Called on an agent's behalf.
            InvalidValueError: Unknown kind, refused or unconfirmed endpoint.
        """

        refuse_agents('provider.create')

        preset = preset_of(payload.kind)

        if preset is None:
            raise InvalidValueError(f'Unknown provider kind {payload.kind}', details={'field': 'kind'})

        endpoint = checked_endpoint(payload.base_url, payload.mode or preset.mode, payload.local_confirmed, self.state.refused_ports())
        issued = issue(self.runtime.pepper())
        name = payload.display_name.strip()

        token = await self.tokens.add(AgentToken(
            name       = f'{name} (provider)',
            lookup     = issued.lookup,
            digest     = issued.digest,
            grants     = READ_ONLY.to_json(),
            purpose    = 'provider',
        ))

        agent = await self.agents.add(Agent(
            public_id       = 'agt_' + ''.join(random.choice(LOOKUP_ALPHABET) for _ in range(16)),
            token_id        = token.id,
            client_key      = f'provider:{token.id}',
            display_name    = name,
            implementation  = preset.label,
            connection_type = 'provider',
            status          = 'connected' if payload.enabled is not False else 'disconnected',
            first_seen_at   = utc_now(),
        ))

        provider = await self.providers.add(AiProvider(
            kind         = payload.kind,
            display_name = name,
            enabled      = payload.enabled is not False,
            agent_id     = agent.id,
            token_id     = token.id,
            **self.endpoint_values(endpoint),
            **self.settings_values(payload, create=True),
        ))

        await self.agents.update(agent, {'client_key': f'provider:{provider.id}'})

        if payload.secret is not None and payload.secret.get_secret_value().strip():
            value = payload.secret.get_secret_value().strip()

            await self.secrets.set(provider.id, value)
            await self.providers.update(provider, {'secret_hint': hint(value) or None})

        await self.audit('provider.create', provider)
        await self.commit()
        await self.announced(provider, 'created')

        return await self.read(provider)

    async def update(self, provider_id: int, payload: ProviderUpdate) -> ProviderRead:
        """
        Change a provider; a new local host or port must be confirmed.
        Disabling it stops its work.
        """

        refuse_agents('provider.update')

        provider = await self.provider(provider_id)
        fields = payload.model_fields_set
        changes: Dict[str, Any] = self.settings_values(payload)

        if {'base_url', 'mode'} & fields:
            current = Authorised(provider.base_url, provider.mode, provider.local_host, provider.local_port)
            endpoint = checked_endpoint(payload.base_url or provider.base_url, payload.mode or provider.mode, payload.local_confirmed, self.state.refused_ports(), current)
            changes.update(self.endpoint_values(endpoint))

        if 'display_name' in fields and payload.display_name:
            changes['display_name'] = payload.display_name.strip()

        disabling = 'enabled' in fields and payload.enabled is False and provider.enabled

        if 'enabled' in fields and payload.enabled is not None:
            changes['enabled'] = payload.enabled

        await self.providers.update(provider, changes)
        await self.sync_agent(provider)

        bridge = await self.withdrawn(provider) if disabling else None

        await self.audit('provider.update', provider)
        await self.commit()

        if bridge is not None:
            await bridge.publish()
            self.stop_turns(provider)

        await self.announced(provider, 'updated')

        return await self.read(provider)

    async def delete(self, provider_id: int) -> None:
        """
        Remove a provider: its work stops, its token is revoked, its
        credential deleted. Its agent and conversations stay as history;
        usage rows stay too.
        """

        refuse_agents('provider.delete')

        provider = await self.provider(provider_id)
        token = await self.grant_token(provider)
        bridge = await self.withdrawn(provider)

        if token is not None and token.revoked_at is None:
            await self.tokens.update(token, {'revoked_at': utc_now(), 'revoked_reason': 'provider_removed'})

        if provider.agent_id is not None:
            agent = await self.agents.get(provider.agent_id)

            if agent is not None:
                await self.agents.update(agent, {'status': 'disconnected', 'disconnected_at': utc_now()})

        await self.secrets.delete(provider.id)
        await self.audit('provider.delete', provider)
        await self.providers.delete(provider)
        await self.commit()
        await bridge.publish()

        self.stop_turns(provider)

        await self.announce(PROVIDER_EVENT, {'id': provider_id, 'action': 'deleted'})
        await self.announce(AGENT_EVENT, {'action': 'provider_removed'})

    @staticmethod
    def endpoint_values(endpoint: Authorised) -> Dict[str, Any]:
        """
        Columns of a checked endpoint.
        """

        return {'base_url': endpoint.base_url, 'mode': endpoint.mode, 'local_host': endpoint.host, 'local_port': endpoint.port}

    @staticmethod
    def settings_values(payload, create: bool = False) -> Dict[str, Any]:
        """
        Columns of the model, limit, price and budget fields set.
        """

        fields = payload.model_fields_set
        values = {name: getattr(payload, name) for name in OPTIONAL if name in fields or (create and getattr(payload, name) is not None)}

        for name in REQUIRED:
            if getattr(payload, name) is not None and (name in fields or create):
                values[name] = getattr(payload, name)

        return values

    async def sync_agent(self, provider: AiProvider) -> None:
        """
        Keep the provider agent's name and status in step.
        """

        agent = await self.agents.get(provider.agent_id) if provider.agent_id is not None else None

        if agent is not None:
            status = 'connected' if provider.enabled else 'disconnected'
            await self.agents.update(agent, {'display_name': provider.display_name, 'status': status, 'last_seen_at': utc_now()})

    async def withdrawn(self, provider: AiProvider) -> BridgeWithdrawal:
        """
        Stop the provider agent's Bridge work in this transaction.
        """

        bridge = BridgeWithdrawal(self.session, self.bus, self.runtime)

        if provider.agent_id is not None:
            await bridge.withdraw([provider.agent_id], 'provider_disabled')

        return bridge

    def stop_turns(self, provider: AiProvider) -> None:
        """
        Cancel the provider's running turns.
        """

        for handle in list(self.state.turns.values()):
            if handle.job is not None and handle.provider_id == provider.id:
                handle.job.cancel()

    async def audit(self, operation: str, provider: AiProvider) -> None:
        """
        Record a user's management operation (never a credential).
        """

        self.session.add(AgentAudit(
            actor       = 'user',
            agent_id    = provider.agent_id,
            token_id    = provider.token_id,
            transport   = 'rest',
            operation   = operation,
            outcome     = 'ok',
            object_refs = {'provider_id': provider.id},
        ))

    async def announced(self, provider: AiProvider, action: str) -> None:
        """
        Tell the interface a provider and its agent changed.
        """

        await self.announce(PROVIDER_EVENT, {'id': provider.id, 'action': action})
        await self.announce(AGENT_EVENT, {'action': f'provider_{action}'})
