"""
The model scans research with, and the user's agreement that what a scan
reads goes to its provider.

Choosing a model is the agreement, so it is kept with where that provider
sends: when its address changes, or another provider takes its place, the
user is asked again before anything is shared.
"""

from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Dict, Optional

from app.core.exceptions import InvalidStateError, InvalidValueError
from app.models import AiProvider
from app.repositories import AiProviderRepository, AppSettingRepository
from app.schemas.scan_research import ResearchModel, ResearchModelIn
from app.services.agents.access import refuse_agents
from app.services.setting_service import SettingService


KEY = 'scans.research'


@dataclass(frozen=True)
class Choice:
    """
    Attributes:
        missing: Why there is no usable model: `no_model`, `model_off`.
    """

    decided:  bool = False
    provider: Optional[AiProvider] = None
    model:    Optional[str] = None
    missing:  Optional[str] = None


def destination(provider: AiProvider) -> Dict[str, Any]:
    """
    Where a provider sends what it is given.
    """

    return {'kind': provider.kind, 'base_url': provider.base_url, 'agent_id': provider.agent_id}


async def chosen(session: Any) -> Choice:
    """
    The user's choice as it stands now.
    """

    setting = await AppSettingRepository(session).get_by_key(KEY)
    value = setting.value if setting is not None and isinstance(setting.value, dict) else None

    if value is None:
        return Choice(missing='no_model')

    if not value.get('provider_id'):
        return Choice(decided=True, missing='no_model')

    provider = await session.get(AiProvider, value['provider_id'])
    model = value.get('model')

    if provider is None or not provider.enabled or value.get('destination') != destination(provider) or not (model or provider.model):
        return Choice(missing='model_off')

    return Choice(decided=True, provider=provider, model=model)


async def ensure_model(session: Any) -> None:
    """
    Research is the point of a scan that has it, so it is never skipped
    quietly while a model is there to do it.

    Raises:
        InvalidStateError: A model is connected but none is chosen.
    """

    if (await chosen(session)).provider is not None:
        return

    if any(provider.enabled and provider.model for provider in await AiProviderRepository(session).ordered()):
        raise InvalidStateError('Choose the model this scan researches with', details={'reason': 'research_model_required'})


async def read(session: Any) -> ResearchModel:
    choice = await chosen(session)
    provider = choice.provider

    return ResearchModel(
        provider_id   = provider.id if provider is not None else None,
        provider_name = provider.display_name if provider is not None else None,
        model         = (choice.model or provider.model) if provider is not None else None,
        decided       = choice.decided,
        ready         = provider is not None,
        missing       = choice.missing,
    )


async def choose(session: Any, bus: Any, payload: ResearchModelIn) -> ResearchModel:
    """
    Raises:
        PermissionDeniedError: An agent asked.
        InvalidValueError: No such model.
        InvalidStateError: The user did not agree to share.
    """

    refuse_agents('scans.research')

    if payload.provider_id is None:
        await SettingService(session, bus).set(KEY, {'provider_id': None})

        return await read(session)

    provider = await session.get(AiProvider, payload.provider_id)

    if provider is None or not provider.enabled:
        raise InvalidValueError('Choose a connected model', details={'field': 'provider_id'})

    if not (payload.model or provider.model):
        raise InvalidValueError('Choose a model', details={'field': 'model'})

    if not payload.confirm_sharing:
        raise InvalidStateError(f'What a scan reads goes to {provider.display_name}; confirm that first', details={'reason': 'sharing_not_confirmed'})

    await SettingService(session, bus).set(KEY, {
        'provider_id': provider.id, 'model': payload.model, 'destination': destination(provider), 'agreed_at': datetime.now(timezone.utc).isoformat(),
    })

    return await read(session)
