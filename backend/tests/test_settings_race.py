"""
A setting saved for the first time by two pieces of work at once, as two
recon runs do with the daily count of a public record service.
"""

import asyncio

from fastapi.testclient import TestClient

from app.repositories.app_setting import AppSettingRepository
from app.services.setting_service import SettingService


def test_two_first_saves_at_once_both_succeed(client: TestClient, monkeypatch) -> None:
    container = client.app.state.container
    find = AppSettingRepository.get_by_key
    looked = 0

    async def together(self: AppSettingRepository, key: str):
        nonlocal looked

        found = await find(self, key)
        looked += 1

        while looked < 2:
            await asyncio.sleep(0.01)

        return found

    async def save(value: int) -> None:
        async with container.session_factory() as session:
            await SettingService(session, container.bus).set('race.test', value)

    async def both() -> None:
        monkeypatch.setattr(AppSettingRepository, 'get_by_key', together)
        await asyncio.gather(save(1), save(2))

    async def read() -> int:
        async with container.session_factory() as session:
            return await SettingService(session, container.bus).get('race.test')

    client.portal.call(both)

    assert client.portal.call(read) in (1, 2)
