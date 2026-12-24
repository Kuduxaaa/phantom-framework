"""
Configuration key rotation: with the new key current and the old one in
PHANTOM_CONFIG_KEY_PREVIOUS, old secrets still decrypt; the rotation
script re-encrypts them so the new key alone reads them; a secret no
given key decrypts stops the rotation before anything is written.
"""

import asyncio

import pytest

from cryptography.fernet import Fernet, InvalidToken
from fastapi.testclient import TestClient
from pydantic import SecretStr
from sqlalchemy import select

from app.config import Settings
from app.core.config_key import config_fernet
from app.models.session_profile import SessionProfile
from app.models.webhook import Webhook
from scripts.rotate_config_key import rotate


def stored(client: TestClient) -> tuple:
    async def load() -> tuple:
        async with client.app.state.container.session_factory() as session:
            hook = (await session.execute(select(Webhook))).scalars().first()
            profile = (await session.execute(select(SessionProfile))).scalars().first()

            return hook.secret, profile.secrets

    return client.portal.call(load)


def test_rotation_moves_secrets_to_the_new_key(client: TestClient, workspace: dict, settings: Settings, monkeypatch: pytest.MonkeyPatch) -> None:
    created = client.post('/api/v1/webhooks', json={'name': 'Hook', 'url': 'https://hooks.example.com/x', 'events': ['finding.created']})

    assert created.status_code == 201, created.text
    assert client.post('/api/v1/session-profiles', json={'name': 'A', 'headers': [{'name': 'Authorization', 'value': 'Bearer old-key-secret'}]}).status_code == 201

    old = settings.CONFIG_KEY_FILE.read_bytes().strip()
    new = Fernet.generate_key()
    hook_before, profile_before = stored(client)

    monkeypatch.setenv('PHANTOM_CONFIG_KEY_PREVIOUS', old.decode())
    config_fernet.cache_clear()

    rotated = settings.model_copy(update={'PHANTOM_CONFIG_KEY': SecretStr(new.decode())})

    assert asyncio.run(rotate(rotated, check=True)) == 0
    assert stored(client) == (hook_before, profile_before)
    assert asyncio.run(rotate(rotated, check=False)) == 0

    hook_after, profile_after = stored(client)

    assert hook_after != hook_before and profile_after != profile_before

    only_new = Fernet(new)

    assert only_new.decrypt(hook_after.encode())
    assert b'old-key-secret' in only_new.decrypt(profile_after.encode())

    with pytest.raises(InvalidToken):
        Fernet(old).decrypt(hook_after.encode())

    config_fernet.cache_clear()


def test_undecryptable_secret_stops_the_rotation(client: TestClient, settings: Settings, monkeypatch: pytest.MonkeyPatch) -> None:
    client.post('/api/v1/webhooks', json={'name': 'Hook', 'url': 'https://hooks.example.com/x', 'events': ['finding.created']})
    before, _profile = stored_hook_only(client)

    monkeypatch.delenv('PHANTOM_CONFIG_KEY_PREVIOUS', raising=False)
    config_fernet.cache_clear()

    unrelated = settings.model_copy(update={'PHANTOM_CONFIG_KEY': SecretStr(Fernet.generate_key().decode())})

    assert asyncio.run(rotate(unrelated, check=False)) == 1
    assert stored_hook_only(client)[0] == before

    config_fernet.cache_clear()


def stored_hook_only(client: TestClient) -> tuple:
    async def load() -> tuple:
        async with client.app.state.container.session_factory() as session:
            hook = (await session.execute(select(Webhook))).scalars().first()

            return hook.secret, None

    return client.portal.call(load)
