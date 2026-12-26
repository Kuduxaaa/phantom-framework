"""
Signature queries.
"""

from typing import Any, List, Optional, Set, Tuple

from sqlalchemy import String, case, cast, delete, func, or_, select, update
from sqlalchemy.orm import load_only

from app.models import Signature, SignatureSource
from app.repositories.base import BaseRepository


IMPORTED = 'nuclei'
"""
Category of the signatures a user imported from Nuclei templates.
"""

OWN = 'custom'
"""
Group the library shows the signatures a user wrote under.
"""

GROUP = case(
    ((Signature.source == SignatureSource.USER) & (func.coalesce(Signature.category, '') != IMPORTED), OWN),
    else_=func.coalesce(Signature.category, 'general'),
)

SUMMARY = load_only(
    Signature.id,
    Signature.signature_id,
    Signature.name,
    Signature.severity,
    Signature.category,
    Signature.tags,
    Signature.version,
    Signature.author,
    Signature.description,
    Signature.is_active,
    Signature.source,
    Signature.execution_count,
    Signature.success_count,
    Signature.updated_at,
)
"""
What a list shows: a template and its matchers are most of a row.
"""


def matching(search: Optional[str], kind: str, group: Optional[str]) -> List[Any]:
    """
    Conditions of the library's search and filter.

    Args:
        search: Case-insensitive substring of name, id, tags or group.
        kind: `all`, `active`, `custom` or `imported`.
        group: Only this group of the library.
    """

    conditions = []
    text = (search or '').strip().lower()

    if text:
        conditions.append(or_(*(
            func.lower(column).contains(text, autoescape=True)
            for column in (Signature.name, Signature.signature_id, cast(Signature.tags, String), GROUP)
        )))

    if kind == 'active':
        conditions.append(Signature.is_active.is_(True))

    elif kind == 'custom':
        conditions.append(GROUP == OWN)

    elif kind == 'imported':
        conditions.append(GROUP == IMPORTED)

    if group:
        conditions.append(GROUP == group)

    return conditions


class SignatureRepository(BaseRepository[Signature]):
    """
    Data access for signatures.
    """

    model = Signature

    async def get_by_signature_id(self, signature_id: str) -> Optional[Signature]:
        """
        Fetch a signature by its template id.

        Args:
            signature_id: Template `id` field.

        Returns:
            The signature or None.
        """

        result = await self.session.execute(
            select(Signature).where(Signature.signature_id == signature_id)
        )

        return result.scalars().first()

    async def search(
        self,
        search:   Optional[str] = None,
        category: Optional[str] = None,
        source:   Optional[SignatureSource] = None,
        active:   Optional[bool] = None,
        summary:  bool = False,
    ) -> List[Signature]:
        """
        List signatures matching optional filters.

        Args:
            search: Case-insensitive substring of name, id or tags.
            category: Exact category.
            source: Built-in or user signatures.
            active: Only active or only inactive signatures.
            summary: Load only what a list shows. A scan reads the
                templates, so it asks for whole rows.

        Returns:
            Signatures ordered by category and name.
        """

        conditions = []

        if search:
            text = search.lower()

            conditions.append(or_(
                func.lower(Signature.name).contains(text, autoescape=True),
                func.lower(Signature.signature_id).contains(text, autoescape=True),
            ))

        if category:
            conditions.append(Signature.category == category)

        if source is not None:
            conditions.append(Signature.source == source)

        if active is not None:
            conditions.append(Signature.is_active.is_(active))

        query = select(Signature).where(*conditions).order_by(Signature.category, Signature.name)

        return await self.all(query.options(SUMMARY) if summary else query)

    async def page(self, conditions: List[Any], offset: int, limit: int) -> List[Signature]:
        """
        Summaries in the order of the library: the user's own first, then
        by group and name.
        """

        order = (case((GROUP == OWN, 0), else_=1), GROUP, func.lower(Signature.name), Signature.id)

        return await self.all(select(Signature).options(SUMMARY).where(*conditions).order_by(*order).offset(offset).limit(limit))

    async def groups(self, conditions: List[Any]) -> List[Tuple[str, int, int, int]]:
        """
        Every group with how many signatures it has, how many are on and
        how many are built in.
        """

        name = GROUP.label('name')
        active = func.sum(case((Signature.is_active.is_(True), 1), else_=0))
        builtin = func.sum(case((Signature.source == SignatureSource.BUILTIN, 1), else_=0))
        rows = await self.session.execute(select(name, func.count(), active, builtin).where(*conditions).group_by(name))

        return [tuple(row) for row in rows]

    async def switch(self, conditions: List[Any], active: bool) -> int:
        """
        Turn the matching signatures on or off; how many changed.
        """

        result = await self.session.execute(
            update(Signature)
            .where(*conditions, Signature.is_active.is_not(active))
            .values(is_active=active)
            .execution_options(synchronize_session=False)
        )

        return result.rowcount

    async def remove(self, conditions: List[Any]) -> int:
        """
        Delete the matching signatures; how many there were.
        """

        result = await self.session.execute(delete(Signature).where(*conditions).execution_options(synchronize_session=False))

        return result.rowcount

    async def signature_ids(self) -> Set[str]:
        """
        Every template id in use.
        """

        return set((await self.session.execute(select(Signature.signature_id))).scalars())

    async def list_by_source(self, source: SignatureSource) -> List[Signature]:
        """
        List every signature from one source.

        Args:
            source: Signature source.

        Returns:
            Signatures from that source.
        """

        return await self.list(Signature.source == source)
