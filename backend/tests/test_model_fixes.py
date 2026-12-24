"""
Regression tests for schema-only model defects: Finding.mark_reported,
the SystemConfig encryption key and the Scan pause transitions.
(The retired target-scoped `Asset` model and its hash are superseded by
`ResearchAsset`, docs/guides/assets.md.)
"""

import os
import stat

from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from cryptography.fernet import Fernet
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.config import Settings
from app.core.config_key import ConfigKeyError, config_fernet, load_key
from app.core.exceptions import InvalidStateError
from app.database import build_engine
from app.models import Finding, FindingStatus, Scan, ScanStatus, Target, Workspace
from app.models.scan import TRANSITIONS
from app.models.system_config import SystemConfig
from tests.conftest import _create_schema


def test_mark_reported_records_aware_utc_once() -> None:
    """
    Reporting sets an aware UTC time; reporting again keeps the first one.
    """

    finding = Finding(title='t')
    before = datetime.now(timezone.utc)

    finding.mark_reported()
    first = finding.reported_at

    assert finding.status == FindingStatus.REPORTED
    assert first.tzinfo is not None and first.utcoffset() == timedelta(0)
    assert before <= first <= datetime.now(timezone.utc)

    finding.mark_reported()

    assert finding.reported_at == first


async def test_reported_at_round_trips(tmp_path: Path) -> None:
    """
    A reported finding stores its time zone.
    """

    url = f'sqlite+aiosqlite:///{(tmp_path / "models.db").as_posix()}'
    await _create_schema(url)

    engine = build_engine(url)
    factory = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)

    try:
        async with factory() as session:
            workspace = Workspace(name='v', target_domain='example.com')
            target = Target(identifier='example.com')
            finding = Finding(title='t', target=target)
            finding.mark_reported()

            session.add_all([workspace, target, finding])
            await session.commit()

        async with factory() as session:
            stored = await session.get(Finding, finding.id)

            assert stored.reported_at.replace(tzinfo=timezone.utc) == finding.reported_at

    finally:
        await engine.dispose()


def test_config_key_from_environment_wins(tmp_path: Path) -> None:
    """
    A valid PHANTOM_CONFIG_KEY is used as is and no key file is created.
    """

    key = Fernet.generate_key()

    assert load_key(key.decode(), tmp_path / 'config.key') == key
    assert not (tmp_path / 'config.key').exists()

    with pytest.raises(ConfigKeyError, match='PHANTOM_CONFIG_KEY'):
        load_key('not-a-key', tmp_path / 'config.key')


def test_config_key_file_is_created_once_and_never_replaced(tmp_path: Path) -> None:
    """
    Without the variable the key file is created once (0600 on POSIX), the
    same key is returned afterwards, and a corrupt file is an error rather
    than a silent new key.
    """

    path = tmp_path / 'keys' / 'config.key'

    first = load_key(None, path)
    second = load_key(None, path)

    assert first == second

    if os.name == 'posix':
        assert stat.S_IMODE(os.stat(path).st_mode) == 0o600

    path.write_bytes(b'corrupt')

    with pytest.raises(ConfigKeyError, match='not a valid Fernet key'):
        load_key(None, path)

    assert path.read_bytes() == b'corrupt'


def test_system_config_values_survive_a_new_process(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """
    A value encrypted with the persisted key decrypts with a fresh Fernet
    built from the same key file, as after a restart.
    """

    path = tmp_path / 'config.key'
    configured = Settings(CONFIG_KEY_FILE=path)

    monkeypatch.setattr('app.models.system_config.settings', configured)
    config_fernet.cache_clear()

    entry = SystemConfig(key='api.token')
    entry.set_value('s3cret', encrypt=True)

    assert entry.is_encrypted is True
    assert 's3cret' not in entry.value

    config_fernet.cache_clear()

    assert entry.get_value() == 's3cret'
    assert Fernet(path.read_bytes().strip()).decrypt(entry.value.encode()) == b's3cret'

    config_fernet.cache_clear()


def test_pause_transitions() -> None:
    """
    Only a running scan pauses; a paused scan resumes, finishes, fails or
    is cancelled, and cannot be started again from queued rules.
    """

    assert TRANSITIONS[ScanStatus.PAUSED] == frozenset({ScanStatus.RUNNING, ScanStatus.COMPLETED, ScanStatus.CANCELLED, ScanStatus.FAILED})

    queued = Scan(status=ScanStatus.QUEUED)

    with pytest.raises(InvalidStateError):
        queued.pause()

    running = Scan(status=ScanStatus.RUNNING)
    running.pause()

    assert running.status == ScanStatus.PAUSED
    assert running.is_active

    running.resume()

    assert running.status == ScanStatus.RUNNING

    running.pause()
    running.fail('Interrupted')

    assert running.status == ScanStatus.FAILED
