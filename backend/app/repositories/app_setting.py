"""
Application setting queries.
"""

from typing import Any, Optional

from sqlalchemy import JSON, Integer, Text, cast, delete, select, update
from sqlalchemy.exc import IntegrityError

from app.models import AppSetting
from app.repositories.base import BaseRepository


class AppSettingRepository(BaseRepository[AppSetting]):
    """
    Data access for persisted key/value settings.
    """

    model = AppSetting

    async def get_by_key(self, key: str) -> Optional[AppSetting]:
        """
        Fetch a setting by key.

        Args:
            key: Setting key.

        Returns:
            The setting or None.
        """

        result = await self.session.execute(select(AppSetting).where(AppSetting.key == key))

        return result.scalars().first()

    async def put(self, key: str, value: Any) -> AppSetting:
        """
        Create or replace a setting value. Another piece of work may
        create the same one at that moment; then its row is replaced.

        Args:
            key: Setting key.
            value: JSON-serialisable value.

        Returns:
            The stored setting.
        """

        setting = await self.get_by_key(key)

        if setting is None:
            try:
                async with self.session.begin_nested():
                    return await self.create({'key': key, 'value': value})

            except IntegrityError:
                setting = (await self.session.execute(select(AppSetting).where(AppSetting.key == key))).scalar_one()

        return await self.update(setting, {'value': value})

    async def count_up(self, family: str, name: str, limit: int) -> bool:
        """
        Add one to a counter, unless it is at its limit. The database
        checks and adds in one statement, so no two callers get the same
        number and none goes past the limit.

        Args:
            family: What the counters of one kind start with. Starting a
                new counter removes the other ones of its family.
            name: Which counter of the family, for example a day.
            limit: Highest number it may reach.

        Returns:
            Whether one was added.
        """

        key = f'{family}{name}'

        if await self.get_by_key(key) is None:
            await self.session.execute(delete(AppSetting).where(AppSetting.key.startswith(family, autoescape=True), AppSetting.key != key))

            try:
                async with self.session.begin_nested():
                    await self.create({'key': key, 'value': 0})

            except IntegrityError:
                pass

        used = cast(cast(AppSetting.value, Text), Integer)
        added = await self.session.execute(
            update(AppSetting)
            .where(AppSetting.key == key, used < limit)
            .values(value=cast(cast(used + 1, Text), JSON))
            .execution_options(synchronize_session=False)
        )

        return added.rowcount == 1
