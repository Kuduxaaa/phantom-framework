"""
Application setting queries.
"""

from typing import Any, Optional

from sqlalchemy import select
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
