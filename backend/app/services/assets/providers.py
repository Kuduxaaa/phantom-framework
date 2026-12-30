"""
Passive data providers (`docs/guides/assets.md`, "Passive providers").

Every lookup is the user's: agents neither look up nor set keys. A
lookup is only for a domain the workspace's scope allows, counts against
the provider's daily quota (attempts count too), and sends nothing to
the target. Names found become `discovered` assets observed by
`provider` with the provider, domain and date as their source record,
so every one can be traced to where it came from. Keys are encrypted
with the configuration key, never returned, and used only for their
own provider.
"""

from datetime import date, datetime, timezone
from typing import Any, Dict, List, Optional

import httpx

from app.config import Settings
from app.core.assets.keys import host_draft
from app.core.assets.providers import PROVIDERS, Provider
from app.core.assets.structure import with_parents
from app.core.assets.types import ReviewState, SourceKind
from app.core.config_key import config_fernet
from app.core.exceptions import ConflictError, InvalidValueError, NotFoundError
from app.repositories.app_setting import AppSettingRepository
from app.schemas.assets.providers import ProviderLookup, ProviderRead
from app.services.assets.access import AssetAccess, current_actor
from app.services.assets.inventory_service import user_only
from app.services.assets.records import Source
from app.services.assets.writer import AssetWriter
from app.services.setting_service import SettingService


KEY = 'providers.state'

COUNTS = 'providers.used.'

TIMEOUT = 30.0

MAX_BYTES = 10 * 1024 * 1024


class ProviderService(AssetAccess):
    """
    Provider keys, quotas and lookups.
    """

    def __init__(self, session: Any, bus: Any, settings: Settings, transport: Optional[httpx.AsyncBaseTransport] = None):
        super().__init__(session, bus)
        self.settings = settings
        self.transport = transport

    def fernet(self) -> Any:
        secret = self.settings.PHANTOM_CONFIG_KEY

        return config_fernet(secret.get_secret_value() if secret else None, self.settings.CONFIG_KEY_FILE)

    async def state(self) -> Dict[str, Dict[str, Any]]:
        return dict(await SettingService(self.session, self.bus).get(KEY, {}) or {})

    async def save(self, state: Dict[str, Dict[str, Any]]) -> None:
        await SettingService(self.session, self.bus).set(KEY, state)

    def provider(self, name: str) -> Provider:
        if name not in PROVIDERS:
            raise NotFoundError('Provider', name)

        return PROVIDERS[name]

    async def used_today(self, name: str) -> int:
        return int(await SettingService(self.session, self.bus).get(f'{COUNTS}{name}.{date.today().isoformat()}', 0))

    async def spend(self, provider: Provider) -> None:
        """
        Count one lookup against today's quota.

        Raises:
            ConflictError: The quota is spent.
        """

        counted = await AppSettingRepository(self.session).count_up(f'{COUNTS}{provider.name}.', date.today().isoformat(), provider.daily_limit)
        await self.commit()

        if not counted:
            raise ConflictError(f'The daily quota of {provider.daily_limit} {provider.title} lookups is spent', details={'provider': provider.name, 'limit': provider.daily_limit})

    async def list(self) -> List[ProviderRead]:
        state = await self.state()

        return [
            ProviderRead(
                name=provider.name, title=provider.title, needs_key=provider.needs_key,
                configured=not provider.needs_key or bool((state.get(provider.name) or {}).get('key')),
                used_today=await self.used_today(provider.name), daily_limit=provider.daily_limit,
            )
            for provider in PROVIDERS.values()
        ]

    async def set_key(self, name: str, key: Optional[str]) -> ProviderRead:
        """
        Store (or with None, forget) a provider's key, encrypted.
        """

        user_only('Changing a provider key')

        provider = self.provider(name)

        if not provider.needs_key:
            raise InvalidValueError(f'{provider.title} needs no key', details={'provider': name})

        state = await self.state()
        entry = dict(state.get(name) or {})
        entry['key'] = self.fernet().encrypt(key.encode()).decode() if key else None
        state[name] = entry
        await self.save(state)

        return next(item for item in await self.list() if item.name == name)

    async def fetch(self, provider: Provider, domain: str, key: Optional[str]) -> str:
        url, headers = provider.request(domain, key)

        async with httpx.AsyncClient(transport=self.transport, timeout=TIMEOUT, follow_redirects=False) as client:
            try:
                response = await client.get(url, headers=headers)
            except httpx.HTTPError as error:
                raise InvalidValueError(f'{provider.title} could not be reached: {error.__class__.__name__}', details={'provider': provider.name}) from error

        if response.status_code in (401, 403):
            raise InvalidValueError(f'{provider.title} refused the key', details={'provider': provider.name, 'status': response.status_code})

        if response.status_code == 429:
            raise ConflictError(f'{provider.title} is rate limiting; try later', details={'provider': provider.name})

        if response.status_code != 200 or len(response.content) > MAX_BYTES:
            raise InvalidValueError(f'{provider.title} answered {response.status_code}', details={'provider': provider.name})

        return response.text

    async def names(self, payload: ProviderLookup) -> List[str]:
        """
        The names a provider knows at or below an in-scope domain; counts
        against its daily quota.
        """

        provider = self.provider(payload.provider)
        workspace = await self.workspace()
        domain = payload.domain.strip().lower().lstrip('*.').rstrip('.')

        if not workspace.scope.allows(domain):
            raise InvalidValueError(f'{domain} is not in this workspace\'s scope; providers are asked only about in-scope names', details={'domain': domain})

        key = None

        if provider.needs_key:
            entry = (await self.state()).get(provider.name) or {}

            if not entry.get('key'):
                raise InvalidValueError(f'Add your {provider.title} key first', details={'provider': provider.name})

            key = self.fernet().decrypt(entry['key'].encode()).decode()

        await self.spend(provider)

        try:
            return provider.names(domain, await self.fetch(provider, domain, key))
        except ValueError as error:
            raise InvalidValueError(f'{provider.title}: {error}', details={'provider': provider.name}) from error

    async def lookup(self, payload: ProviderLookup) -> Dict[str, Any]:
        """
        Ask one provider about an in-scope domain and record what it
        names.

        Raises:
            InvalidValueError: Domain outside the scope, no key, or a bad
                answer.
            ConflictError: The daily quota is spent.
        """

        user_only('Looking up a passive provider')

        provider = self.provider(payload.provider)
        workspace = await self.workspace()
        domain = payload.domain.strip().lower().lstrip('*.').rstrip('.')
        names = await self.names(payload)
        used = await self.used_today(provider.name)

        now = datetime.now(timezone.utc)
        source = Source(SourceKind.PROVIDER, f'{provider.name}:{domain}:{now.date().isoformat()}', None, now)
        items = []

        for name in names:
            draft = host_draft(name, 0.6)

            if draft is not None:
                items.append((source, with_parents(draft)))

        stats = await AssetWriter(self.session, workspace.scope, actor=current_actor(), review=ReviewState.DISCOVERED).write(items) if items else None
        await self.commit()

        if stats is not None:
            await self.changed('imported', sorted(stats.created_ids))

        return {'provider': provider.name, 'domain': domain, 'names': len(names), 'created': len(stats.created_ids) if stats else 0, 'used_today': used, 'daily_limit': provider.daily_limit}
