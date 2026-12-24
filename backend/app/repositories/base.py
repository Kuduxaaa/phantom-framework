"""
Generic repository.

Repositories encapsulate queries for one model. They never commit: the
service that owns the use case decides the transaction boundary, so a use
case touching several repositories stays atomic.
"""

from typing import Any, Dict, Generic, List, Optional, Sequence, Type, TypeVar

from sqlalchemy import Select, delete as sa_delete, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.database import Base


ModelType = TypeVar('ModelType', bound=Base)


class BaseRepository(Generic[ModelType]):
    """
    CRUD primitives shared by every repository.

    Attributes:
        model: Mapped model class handled by the repository.
        session: Database session of the current unit of work.
    """

    model: Type[ModelType]

    def __init__(self, session: AsyncSession):
        self.session = session

    async def get(self, id: int) -> Optional[ModelType]:
        """
        Fetch one record by primary key.

        Args:
            id: Primary key.

        Returns:
            The record or None.
        """

        return await self.session.get(self.model, id)

    async def list(
        self,
        *conditions: Any,
        order_by:    Sequence[Any] = (),
        offset:      int = 0,
        limit:       Optional[int] = None,
    ) -> List[ModelType]:
        """
        List records matching the given SQL conditions.

        Args:
            *conditions: SQLAlchemy boolean expressions combined with AND.
            order_by: Ordering expressions.
            offset: Number of rows to skip.
            limit: Maximum number of rows, or None for all.

        Returns:
            Matching records.
        """

        query = select(self.model).where(*conditions).order_by(*order_by).offset(offset)

        if limit is not None:
            query = query.limit(limit)

        return await self.all(query)

    async def count(self, *conditions: Any) -> int:
        """
        Count records matching the given SQL conditions.

        Args:
            *conditions: SQLAlchemy boolean expressions combined with AND.

        Returns:
            Number of matching rows.
        """

        query = select(func.count()).select_from(self.model).where(*conditions)
        result = await self.session.execute(query)

        return int(result.scalar_one())

    async def all(self, query: Select) -> List[ModelType]:
        """
        Execute a select statement and return its entities.

        Args:
            query: Select statement for this repository's model.

        Returns:
            Resulting entities.
        """

        result = await self.session.execute(query)

        return list(result.scalars().all())

    async def add(self, entity: ModelType) -> ModelType:
        """
        Stage a new entity, flush it and load server-generated values.

        Args:
            entity: Transient entity.

        Returns:
            The persisted entity.
        """

        self.session.add(entity)

        await self.session.flush()
        await self.session.refresh(entity)

        return entity

    async def create(self, values: Dict[str, Any]) -> ModelType:
        """
        Build and stage a new entity from a values dictionary.

        Args:
            values: Column values.

        Returns:
            The persisted entity.
        """

        return await self.add(self.model(**values))

    async def update(self, entity: ModelType, values: Dict[str, Any]) -> ModelType:
        """
        Apply values, flush and reload server-generated values.

        Args:
            entity: Persistent entity.
            values: Column values to set.

        Returns:
            The updated entity.
        """

        for key, value in values.items():
            setattr(entity, key, value)

        await self.session.flush()
        await self.session.refresh(entity)

        return entity

    async def delete(self, entity: ModelType) -> None:
        """
        Delete an entity with a single DELETE statement.

        Dependent rows are removed by the database's ON DELETE rules rather
        than by ORM cascades, which would lazy-load collections (not allowed
        in async sessions) and scale poorly for large workspace.

        Args:
            entity: Persistent entity.
        """

        await self.session.execute(sa_delete(self.model).where(self.model.id == entity.id))
        self.session.expunge(entity)
