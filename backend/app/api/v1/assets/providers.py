"""
Passive data providers (`docs/guides/assets.md`, "Passive providers").
User only: agents and agent transports are refused.
"""

from typing import Any, Dict, List

from fastapi import APIRouter

from app.api.deps import ContainerDep, SessionDep
from app.api.v1.connections.guard import UserOnly
from app.schemas.assets.providers import ProviderKey, ProviderLookup, ProviderRead
from app.services.assets.providers import ProviderService


router = APIRouter(tags=['assets'], dependencies=UserOnly)


def service(session: SessionDep, container: ContainerDep) -> ProviderService:
    return ProviderService(session, container.bus, container.settings, getattr(container, 'provider_transport', None))


@router.get('/asset-providers', response_model=List[ProviderRead])
async def list_providers(session: SessionDep, container: ContainerDep) -> List[ProviderRead]:
    """
    Providers, whether each has its key, and today's quota use.
    """

    return await service(session, container).list()


@router.put('/asset-providers/{name}/key', response_model=ProviderRead)
async def set_provider_key(name: str, payload: ProviderKey, session: SessionDep, container: ContainerDep) -> ProviderRead:
    """
    Store or forget a provider's key (encrypted, never returned).
    """

    return await service(session, container).set_key(name, payload.key)


@router.post('/assets/providers/lookup')
async def provider_lookup(payload: ProviderLookup, session: SessionDep, container: ContainerDep) -> Dict[str, Any]:
    """
    Ask a provider about an in-scope domain; the names become discovered
    assets attributed to the provider.
    """

    return await service(session, container).lookup(payload)
