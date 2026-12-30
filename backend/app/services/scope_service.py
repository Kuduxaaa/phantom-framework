"""
Typed scope entries of a workspace (`app.core.scope_entries`,
`docs/guides/workspace.md`).

Entries are the record; `workspace.scope_rules` is the scope in effect,
recomputed from them whenever they change and whenever a date passes
(`follow_scope_dates`). A change in effect bumps the policy version,
re-flags history and assets, and is announced like any workspace update;
an entry passing its end date is also announced as `scope.expired`.

Widening is the user's decision. An agent with `engagement.update` may
add exclusions and remove inclusions; adding an inclusion, removing an
exclusion or editing an entry is refused.
"""

import asyncio

from datetime import date, datetime, timezone
from typing import Any, List, Optional

from sqlalchemy import select

from app.core.agents.context import current_principal, in_agent_call, require
from app.core.agents.permissions import Action, Resource
from app.core.background import every
from app.core.engagement import rules_from
from app.core.exceptions import ConflictError, InvalidValueError, NotFoundError, PermissionDeniedError
from app.core.scope_entries import effective_rules, entry_from, same_rules
from app.models import ScopeEntryRecord, Workspace, current_workspace
from app.repositories import ScopeEntryRepository, rescope_assets
from app.repositories.scope_entry import entry_of, values_of
from app.schemas.scope import ScopeEntryInput, ScopeEntryPatch, ScopeEntryRead
from app.services.base import BaseService
from app.services.workspace_service import WorkspaceService
from app.utils.logger import logger


EXPIRED_EVENT = 'scope.expired'

CHECK_SECONDS = 600

MAX_ENTRIES = 2000


def today_of(workspace: Workspace, now: Optional[datetime] = None) -> date:
    """
    The workspace's day, in its engagement time zone.
    """

    return rules_from(workspace.engagement).day(now or datetime.now(timezone.utc))


class ScopeService(BaseService):
    """
    List, add, change and remove scope entries; keep the scope in effect.
    """

    def __init__(self, session: Any, bus: Any):
        super().__init__(session, bus)

        self.workspace = WorkspaceService(session, bus)

    async def rows(self) -> List[ScopeEntryRecord]:
        return await ScopeEntryRepository(self.session).of_workspace()

    async def owned(self, entry_id: int) -> ScopeEntryRecord:
        row = await self.session.get(ScopeEntryRecord, entry_id)

        if row is None:
            raise NotFoundError('Scope entry', entry_id)

        return row

    def read(self, row: ScopeEntryRecord, today: date) -> ScopeEntryRead:
        return ScopeEntryRead.model_validate({**{column: getattr(row, column) for column in ('id', 'value', 'kind', 'effect', 'eligibility', 'source', 'note', 'starts_on', 'ends_on', 'actor', 'created_at')}, 'in_effect': entry_of(row).in_effect(today)})

    async def list(self) -> List[ScopeEntryRead]:
        """
        Every entry of a workspace, inclusions first, each with whether it is
        in effect today.
        """

        require(Resource.ENGAGEMENT, Action.READ)

        workspace = await self.workspace.get()
        today = today_of(workspace)

        return [self.read(row, today) for row in await self.rows()]

    async def add(self, payload: ScopeEntryInput) -> ScopeEntryRead:
        """
        Add an entry; an agent may add exclusions only.

        Raises:
            PermissionDeniedError: An agent adding an inclusion.
            InvalidValueError: A malformed entry, or too many.
            ConflictError: The same entry is already there.
        """

        require(Resource.ENGAGEMENT, Action.UPDATE)

        entry = entry_from(payload.model_dump(mode='json'))

        if in_agent_call() and entry.effect == 'include':
            raise PermissionDeniedError('Only the user can widen a workspace scope; agents may add exclusions', details={'value': entry.value})

        workspace = await self.workspace.get()
        rows = await self.rows()

        if len(rows) >= MAX_ENTRIES:
            raise InvalidValueError(f'A workspace holds at most {MAX_ENTRIES} scope entries', details={'limit': MAX_ENTRIES})

        if any(entry_of(row) == entry for row in rows):
            raise ConflictError(f'{entry.value} is already in the scope rules', details={'value': entry.value})

        principal = current_principal()
        row = ScopeEntryRecord(actor='agent' if principal is not None and principal.is_agent else 'user', **values_of(entry))
        self.session.add(row)
        await self.session.flush()

        await self.apply(workspace, [*rows, row])

        return self.read(row, today_of(workspace))

    async def update(self, entry_id: int, payload: ScopeEntryPatch) -> ScopeEntryRead:
        """
        Change an entry (user only): its value, kind, effect, eligibility,
        wording or dates.
        """

        require(Resource.ENGAGEMENT, Action.UPDATE)

        if in_agent_call():
            raise PermissionDeniedError('Scope entries are changed by the user; agents may add exclusions or remove inclusions', details={'entry_id': entry_id})

        workspace = await self.workspace.get()
        row = await self.owned(entry_id)
        merged = entry_from({**entry_of(row).to_json(), **payload.model_dump(mode='json', exclude_unset=True)})

        for key, value in values_of(merged).items():
            setattr(row, key, value)

        await self.session.flush()
        await self.apply(workspace, await self.rows())

        return self.read(row, today_of(workspace))

    async def remove(self, entry_id: int) -> None:
        """
        Remove an entry; an agent may remove inclusions only.
        """

        require(Resource.ENGAGEMENT, Action.UPDATE)

        workspace = await self.workspace.get()
        row = await self.owned(entry_id)

        if in_agent_call() and row.effect == 'exclude':
            raise PermissionDeniedError('Only the user can widen a workspace scope; agents may not remove exclusions', details={'entry_id': entry_id})

        await self.session.delete(row)
        await self.session.flush()
        await self.apply(workspace, await self.rows())

    async def apply(self, workspace: Workspace, rows: List[ScopeEntryRecord], announce: bool = True) -> bool:
        """
        Recompute the scope in effect and, if it changed, store it, bump
        the policy version, re-flag history and assets, commit and announce.

        Returns:
            Whether the scope in effect changed.
        """

        rules = effective_rules([entry_of(row) for row in rows], today_of(workspace))

        if same_rules(rules, workspace.scope_rules):
            await self.commit()

            return False

        await self.workspace.settings.update(workspace, {'scope_rules': rules, 'policy_version': (workspace.policy_version or 1) + 1})

        rescoped = await self.workspace.rescope_history(workspace)
        assets = await rescope_assets(self.session, workspace.scope)

        await self.commit()

        if announce:
            result = await self.workspace.read(workspace)
            await self.announce('workspace.updated', result.model_dump(mode='json'))

            if rescoped:
                await self.announce('proxy.rescoped', {'changed': rescoped})

            if assets:
                await self.announce('assets.rescoped', {'changed': len(assets)})

        return True


async def apply_scope_dates(session_factory: Any, bus: Any) -> int:
    """
    Recompute the scope in effect of workspace whose entries have dates,
    announcing `scope.expired` for each that changed.

    Returns:
        How many workspace changed.
    """

    changed = 0

    try:
        async with session_factory() as session:
            service = ScopeService(session, bus)
            dated = (await session.execute(select(ScopeEntryRecord.id).where((ScopeEntryRecord.starts_on.is_not(None)) | (ScopeEntryRecord.ends_on.is_not(None))).limit(1))).first()

            if dated is not None:
                workspace = await current_workspace(session)
                before = dict(workspace.scope_rules or {})

                if await service.apply(workspace, await service.rows()):
                    changed += 1
                    await service.announce(EXPIRED_EVENT, {'before': before, 'after': workspace.scope_rules, 'policy_version': workspace.policy_version})
                    logger.info('The scope changed with a dated entry (policy v%d)', workspace.policy_version)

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

    await every(CHECK_SECONDS, lambda: apply_scope_dates(session_factory, bus), 'Dated scope entries could not be applied')
