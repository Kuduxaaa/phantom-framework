"""
Reaching a provider from the settings: the connection test and model
discovery. Both go through the provider's adapter and egress guard; the
result of a test is kept on the provider (when, whether it worked, the
error code and a message safe to show).
"""

from typing import List

from app.core.clock import utc_now
from app.schemas.providers import ModelRead, TestResult
from app.services.agents import refuse_agents
from app.services.providers.access import ProviderAccess
from app.services.providers.discovery_service import probe


class ConnectionService(ProviderAccess):
    """
    Connection test and model discovery.
    """

    async def test(self, provider_id: int) -> TestResult:
        """
        Reach the provider with its credential and list its models.
        Never raises for a provider failure: the result says what failed.
        """

        refuse_agents('provider.test')

        provider = await self.provider(provider_id)
        result = await probe(await self.adapter(provider))

        await self.providers.update(provider, {
            'last_test_at':    utc_now(),
            'last_test_ok':    result.ok,
            'last_test_code':  result.code,
            'last_test_error': result.message,
        })

        await self.commit()
        await self.announce('ai.provider.updated', {'id': provider.id, 'action': 'tested'})

        return result

    async def models(self, provider_id: int) -> List[ModelRead]:
        """
        The models the provider offers now.

        Raises:
            ProviderFailedError: The provider refused or failed.
            EgressRefusedError: The destination is refused.
        """

        refuse_agents('provider.models')

        provider = await self.provider(provider_id)
        adapter = await self.adapter(provider)

        return [ModelRead(**model.__dict__) for model in await adapter.list_models()]
