"""
Typed scope entries of a vault (`app.core.scope_entries`,
`docs/guides/vaults.md`).

Entries are the record; `vaults.scope_rules` is the scope in effect,
recomputed from them whenever they change and whenever a date passes
(`follow_scope_dates`). A change in effect bumps the policy version,
re-flags history and assets, and is announced like any vault update;
an entry passing its end date is also announced as `scope.expired`.

Widening is the user's decision. An agent with `vault_meta.update` may
add exclusions and remove inclusions; adding an inclusion, removing an
exclusion or editing an entry is refused.
"""

import asyncio

from datetime import date, datetime, timezone
from typing import Any, Dict, List, Optional

from sqlalchemy import select

from app.core.agents.context import current_principal, in_agent_call, require
from app.core.agents.permissions import Action, Resource
from app.core.engagement import rules_from
from app.core.exceptions import InvalidValueError, NotFoundError, PermissionDeniedError
from app.core.scope_entries import effective_rules, entry_from, same_rules
from app.models import ScopeEntryRecord, Vault
from app.repositories import ScopeEntryRepository, rescope_assets
from app.repositories.scope_entry import entry_of, values_of
from app.schemas.scope import ScopeEntryInput, ScopeEntryPatch, ScopeEntryRead
from app.services.base import BaseService
from app.services.vault_service import VaultService
from app.utils.logger import logger


EXPIRED_EVENT = 'scope.expired'

CHECK_SECONDS = 600

MAX_ENTRIES = 2000


def today_of(vault: Vault, now: Optional[datetime] = None) -> date:
    """
    The vault's day, in its engagement time zone.
    """

    return rules_from(vault.engagement).day(now or datetime.now(timezone.utc))


class ScopeService(BaseService):
    """
    List, add, change and remove scope entries; keep the scope in effect.
    """

    def __init__(self, session: Any, bus: Any):
        super().__init__(session, bus)

        self.vaults = VaultService(session, bus)

    async def rows(self, vault_id: int) -> List[ScopeEntryRecord]:
        return await ScopeEntryRepository(self.session).of_vault(vault_id)

    async def owned(self, vault_id: int, entry_id: int) -> ScopeEntryRecord:
        row = await self.session.get(ScopeEntryRecord, entry_id)

        if row is None or row.vault_id != vault_id:
            raise NotFoundError('Scope entry', entry_id)

        return row

    def read(self, row: ScopeEntryRecord, today: date) -> ScopeEntryRead:
        return ScopeEntryRead.model_validate({**{column: getattr(row, column) for column in ('id', 'value', 'kind', 'effect', 'eligibility', 'source', 'note', 'starts_on', 'ends_on', 'actor', 'created_at')}, 'in_effect': entry_of(row).in_effect(today)})

    async def list(self, vault_id: int) -> List[ScopeEntryRead]:
        """
        Every entry of a vault, inclusions first, each with whether it is
        in effect today.
        """

        require(Resource.VAULT_META, Action.READ, vault_id)

        vault = await self.vaults.get(vault_id)
        today = today_of(vault)

        return [self.read(row, today) for row in await self.rows(vault_id)]

    async def add(self, vault_id: int, payload: ScopeEntryInput) -> ScopeEntryRead:
        """
        Add an entry; an agent may add exclusions only.

        Raises:
            PermissionDeniedError: An agent adding an inclusion.
            InvalidValueError: A malformed entry, or too many.
        """

        require(Resource.VAULT_META, Action.UPDATE, vault_id)

        entry = entry_from(payload.model_dump(mode='json'))

        if in_agent_call() and entry.effect == 'include':
            raise PermissionDeniedError('Only the user can widen a workspace scope; agents may add exclusions', details={'value': entry.value})

        vault = await self.vaults.get(vault_id)
        rows = await self.rows(vault_id)

        if len(rows) >= MAX_ENTRIES:
            raise InvalidValueError(f'A workspace holds at most {MAX_ENTRIES} scope entries', details={'limit': MAX_ENTRIES})

        principal = current_principal()
        row = ScopeEntryRecord(vault_id=vault_id, actor='agent' if principal is not None and principal.is_agent else 'user', **values_of(entry))
        self.session.add(row)
        await self.session.flush()

        await self.apply(vault, [*rows, row])

        return self.read(row, today_of(vault))

    async def update(self, vault_id: int, entry_id: int, payload: ScopeEntryPatch) -> ScopeEntryRead:
        """
        Change an entry (user only): its value, kind, effect, eligibility,
        wording or dates.
        """

        require(Resource.VAULT_META, Action.UPDATE, vault_id)

        if in_agent_call():
            raise PermissionDeniedError('Scope entries are changed by the user; agents may add exclusions or remove inclusions', details={'entry_id': entry_id})

        vault = await self.vaults.get(vault_id)
        row = await self.owned(vault_id, entry_id)
        merged = entry_from({**entry_of(row).to_json(), **payload.model_dump(mode='json', exclude_unset=True)})

        for key, value in values_of(merged).items():
            setattr(row, key, value)

        await self.session.flush()
        await self.apply(vault, await self.rows(vault_id))

        return self.read(row, today_of(vault))

    async def remove(self, vault_id: int, entry_id: int) -> None:
        """
        Remove an entry; an agent may remove inclusions only.
        """

        require(Resource.VAULT_META, Action.UPDATE, vault_id)

        vault = await self.vaults.get(vault_id)
        row = await self.owned(vault_id, entry_id)

        if in_agent_call() and row.effect == 'exclude':
            raise PermissionDeniedError('Only the user can widen a workspace scope; agents may not remove exclusions', details={'entry_id': entry_id})

        await self.session.delete(row)
        await self.session.flush()
        await self.apply(vault, await self.rows(vault_id))

    async def apply(self, vault: Vault, rows: List[ScopeEntryRecord], announce: bool = True) -> bool:
        """
        Recompute the scope in effect and, if it changed, store it, bump
        the policy version, re-flag history and assets, commit and announce.

        Returns:
            Whether the scope in effect changed.
        """

        rules = effective_rules([entry_of(row) for row in rows], today_of(vault))

        if same_rules(rules, vault.scope_rules):
            await self.commit()

            return False

        await self.vaults.vaults.update(vault, {'scope_rules': rules, 'policy_version': (vault.policy_version or 1) + 1})

        rescoped = await self.vaults.rescope_history(vault)
        assets = await rescope_assets(self.session, vault.id, vault.scope)

        await self.commit()

        if announce:
            result = await self.vaults.read(vault)
            await self.announce('vault.updated', result.model_dump(mode='json'))

            if rescoped:
                await self.announce('proxy.rescoped', {'vault_id': vault.id, 'changed': rescoped}, vault_id=vault.id)

            if assets:
                await self.announce('assets.rescoped', {'vault_id': vault.id, 'changed': len(assets)}, vault_id=vault.id)

        return True


async def apply_scope_dates(session_factory: Any, bus: Any) -> int:
    """
    Recompute the scope in effect of vaults whose entries have dates,
    announcing `scope.expired` for each that changed.

    Returns:
        How many vaults changed.
    """

    changed = 0

    try:
        async with session_factory() as session:
            service = ScopeService(session, bus)
            ids = (await session.execute(select(ScopeEntryRecord.vault_id).where((ScopeEntryRecord.starts_on.is_not(None)) | (ScopeEntryRecord.ends_on.is_not(None))).distinct())).scalars().all()

            for vault_id in ids:
                vault = await session.get(Vault, vault_id)

                if vault is None:
                    continue

                before = dict(vault.scope_rules or {})

                if await service.apply(vault, await service.rows(vault_id)):
                    changed += 1
                    await service.announce(EXPIRED_EVENT, {'vault_id': vault_id, 'before': before, 'after': vault.scope_rules, 'policy_version': vault.policy_version}, vault_id=vault_id)
                    logger.info('Scope of vault %d changed with a dated entry (policy v%d)', vault_id, vault.policy_version)

    except asyncio.CancelledError:
        raise

    except Exception:
        logger.warning('Could not apply dated scope entries', exc_info=True)

    return changed


async def follow_scope_dates(session_factory: Any, bus: Any) -> None:
    """
    Apply dated scope entries every ten minutes; the start applies them
    once before serving (`apply_scope_dates`), so this waits first.
    """

    while True:
        await asyncio.sleep(CHECK_SECONDS)
        await apply_scope_dates(session_factory, bus)
