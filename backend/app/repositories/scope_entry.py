"""
Scope entries of a workspace (`scope_entries`), and the scope in effect they
give (`app.core.scope_entries`).
"""

from datetime import date
from typing import Any, Dict, List

from sqlalchemy import select

from app.core.scope_entries import NETWORK_KINDS, ScopeEntry, detect_kind, effective_rules, entry_from
from app.models import ScopeEntryRecord
from app.repositories.base import BaseRepository


def entry_of(row: ScopeEntryRecord) -> ScopeEntry:
    """
    The core entry of a row.
    """

    return ScopeEntry(row.value, row.kind, row.effect, row.eligibility, row.source, row.note, row.starts_on, row.ends_on)


def values_of(entry: ScopeEntry) -> Dict[str, Any]:
    """
    Column values of an entry.
    """

    return {**entry.to_json(), 'starts_on': entry.starts_on, 'ends_on': entry.ends_on}


class ScopeEntryRepository(BaseRepository[ScopeEntryRecord]):
    """
    Data access for scope entries.
    """

    model = ScopeEntryRecord

    async def of_workspace(self) -> List[ScopeEntryRecord]:
        """
        A workspace's entries, inclusions first, oldest first.
        """

        result = await self.session.execute(select(ScopeEntryRecord).order_by(ScopeEntryRecord.effect.desc(), ScopeEntryRecord.id))

        return list(result.scalars().all())

    async def effective(self, today: date) -> Dict[str, List[str]]:
        """
        The scope in effect on a day, from the stored entries.
        """

        return effective_rules([entry_of(row) for row in await self.of_workspace()], today)

    async def replace_patterns(self, rules: Dict[str, Any], actor: str) -> None:
        """
        Make the network entries match `{in, out}` pattern lists: missing
        ones are added as manual entries, dropped ones removed; URL, app
        and other entries stay. Invalid legacy exclusions stay exclusions.
        """

        wanted = {('include', value) for value in rules.get('in') or []} | {('exclude', value) for value in rules.get('out') or []}
        present = set()

        for row in await self.of_workspace():
            if row.kind not in NETWORK_KINDS and not (row.kind == 'other' and row.effect == 'exclude' and '://' not in row.value):
                continue

            key = (row.effect, row.value)

            if key in wanted:
                present.add(key)

            else:
                await self.session.delete(row)

        for effect, value in sorted(wanted - present):
            legacy = effect == 'exclude' and detect_kind(value) == 'other'
            entry = ScopeEntry(value, 'other', 'exclude') if legacy else entry_from({'value': value, 'effect': effect})
            self.session.add(ScopeEntryRecord(actor=actor, **values_of(entry)))

        await self.session.flush()
