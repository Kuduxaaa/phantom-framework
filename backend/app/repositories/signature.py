"""
Signature queries.
"""

from typing import List, Optional, Set

from sqlalchemy import func, or_, select

from app.models import Signature, SignatureSource
from app.repositories.base import BaseRepository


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
    ) -> List[Signature]:
        """
        List signatures matching optional filters.

        Args:
            search: Case-insensitive substring of name, id or tags.
            category: Exact category.
            source: Built-in or user signatures.
            active: Only active or only inactive signatures.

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

        return await self.list(*conditions, order_by=(Signature.category, Signature.name))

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
