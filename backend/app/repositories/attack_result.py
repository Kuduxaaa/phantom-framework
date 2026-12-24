"""
Attack result queries.

Results are paged with a keyset on `(sort column, idx)` of one attack,
backed by the `(attack_id, column, idx)` indexes, in either direction.
The caller checks that the attack belongs to the workspace first.
"""

from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Sequence, Tuple

from sqlalchemy import ColumnElement, and_, delete, func, insert, or_, select

from app.models import AttackResult
from app.repositories.base import BaseRepository


SORT_COLUMNS = {
    'index':  AttackResult.idx,
    'status': AttackResult.status_code,
    'length': AttackResult.response_size,
    'time':   AttackResult.duration_ms,
}

BASELINE_INDEX = -1
"""
The `idx` of the baseline ("Original") result: the template with its base
values, sent when the attack starts and pinned above the results. It is
kept out of the paged results, exports and counters, which are the
payloaded requests at indexes 0 and up.
"""


@dataclass
class ResultFilter:
    """
    Criteria for listing an attack's results.

    Attributes:
        sort: `index`, `status`, `length`, `time` or `distance` (how far
            the response length is from the baseline).
        order: `asc` or `desc`.
        after: Cursor: (sort value, idx) of the last row seen.
        limit: Page size.
        statuses: Any of these status codes (0 = no response).
        matched: Only results that matched (True) or did not (False).
        error: Only results with (True) or without (False) an error.
        search: Case-insensitive substring of the payloads.
        baseline_length: The baseline response length, for the `distance`
            sort; None sorts everything as distance 0.
    """

    sort:            str = 'index'
    order:           str = 'asc'
    after:           Optional[Tuple[int, int]] = None
    limit:           int = 100
    statuses:        Sequence[int] = ()
    matched:         Optional[bool] = None
    error:           Optional[bool] = None
    search:          Optional[str] = None
    baseline_length: Optional[int] = None


def like_pattern(text: str) -> str:
    """
    A LIKE pattern for a case-insensitive substring, wildcards escaped.
    """

    return '%' + text.lower().replace('\\', '\\\\').replace('%', '\\%').replace('_', '\\_') + '%'


class AttackResultRepository(BaseRepository[AttackResult]):
    """
    Data access for attack results.
    """

    model = AttackResult

    def conditions(self, attack_id: int, criteria: ResultFilter) -> List[ColumnElement]:
        """
        Conditions of a filter, without the cursor.
        """

        found: List[ColumnElement] = [AttackResult.attack_id == attack_id, AttackResult.idx >= 0]

        if criteria.statuses:
            found.append(AttackResult.status_code.in_(list(criteria.statuses)))

        if criteria.matched is not None:
            found.append(AttackResult.is_match == criteria.matched)

        if criteria.error is True:
            found.append(AttackResult.error.is_not(None))

        if criteria.error is False:
            found.append(AttackResult.error.is_(None))

        if criteria.search:
            found.append(func.lower(AttackResult.payload_text).like(like_pattern(criteria.search), escape='\\'))

        return found

    async def page(self, attack_id: int, criteria: ResultFilter) -> List[AttackResult]:
        """
        One page of results in the requested order.

        Args:
            attack_id: Attack primary key.
            criteria: Filters, sort and cursor.

        Returns:
            Results after the cursor.
        """

        column = self.sort_column(criteria)
        descending = criteria.order == 'desc'
        query = select(AttackResult).where(*self.conditions(attack_id, criteria))

        if criteria.after is not None:
            value, idx = criteria.after

            if descending:
                query = query.where(or_(column < value, and_(column == value, AttackResult.idx < idx)))

            else:
                query = query.where(or_(column > value, and_(column == value, AttackResult.idx > idx)))

        if criteria.sort == 'index':
            order = [AttackResult.idx.desc() if descending else AttackResult.idx.asc()]

        else:
            order = [column.desc(), AttackResult.idx.desc()] if descending else [column.asc(), AttackResult.idx.asc()]

        return await self.all(query.order_by(*order).limit(criteria.limit))

    async def by_index(self, attack_id: int, idx: int) -> Optional[AttackResult]:
        """
        One result by its request index (`-1` is the baseline).
        """

        found = await self.all(select(AttackResult).where(AttackResult.attack_id == attack_id, AttackResult.idx == idx))

        return found[0] if found else None

    async def baseline(self, attack_id: int) -> Optional[AttackResult]:
        """
        The baseline ("Original") result, or None when the attack has none.
        """

        return await self.by_index(attack_id, BASELINE_INDEX)

    async def delete_baseline(self, attack_id: int) -> None:
        """
        Remove the baseline result, so a fresh start can store a new one.
        """

        await self.session.execute(
            delete(AttackResult).where(AttackResult.attack_id == attack_id, AttackResult.idx == BASELINE_INDEX)
        )

    async def insert_many(self, rows: List[Dict[str, Any]]) -> None:
        """
        Insert finished results in one statement.
        """

        if rows:
            await self.session.execute(insert(AttackResult), rows)

    async def indices_from(self, attack_id: int, start: int, limit: int) -> List[int]:
        """
        Request indexes that already have a result, from an index on.
        """

        result = await self.session.execute(
            select(AttackResult.idx)
            .where(AttackResult.attack_id == attack_id, AttackResult.idx >= start)
            .order_by(AttackResult.idx)
            .limit(limit)
        )

        return [int(row[0]) for row in result.all()]

    @staticmethod
    def sort_column(criteria: ResultFilter) -> ColumnElement:
        """
        The column or expression a filter sorts on.
        """

        if criteria.sort == 'distance':
            return func.abs(AttackResult.response_size - (criteria.baseline_length or 0))

        return SORT_COLUMNS[criteria.sort]

    @staticmethod
    def sort_value(result: AttackResult, criteria: ResultFilter) -> int:
        """
        A result's value of the sort column, for its cursor.
        """

        if criteria.sort == 'distance':
            return abs((result.response_size or 0) - (criteria.baseline_length or 0))

        return int(getattr(result, SORT_COLUMNS[criteria.sort].key) or 0)
