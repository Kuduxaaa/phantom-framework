"""
Backup and restore of an installation: a round trip keeps the database,
file contents, the configuration key and the CA; restoring refuses
altered, incomplete or unsafe archives before writing anything, and
never replaces existing data unless asked, moving it aside when it does.
"""

import io
import json
import sqlite3
import tarfile

from contextlib import closing
from pathlib import Path

import pytest

from app.core.backup import Locations, create_backup, restore_backup, sqlite_path, verify
from app.core.exceptions import InvalidStateError, InvalidValueError


def installation(root: Path) -> Locations:
    """
    A small installation: a database with one row, two stored contents,
    an upload in progress, a configuration key and a CA.
    """

    where = Locations(database=root / 'phantom.db', files=root / 'files', config_key=root / 'config.key', ca=root / 'ca', plugins=root / 'plugins')
    root.mkdir(parents=True, exist_ok=True)

    with closing(sqlite3.connect(where.database)) as connection, connection:
        connection.execute('CREATE TABLE notes (id INTEGER PRIMARY KEY, body TEXT)')
        connection.execute("INSERT INTO notes (body) VALUES ('token=abc')")
        connection.execute('CREATE TABLE alembic_version (version_num TEXT)')
        connection.execute("INSERT INTO alembic_version VALUES ('a7c3e9f1d2b4')")

    (where.files / 'v1' / 'objects' / 'ab').mkdir(parents=True)
    (where.files / 'v1' / 'objects' / 'ab' / 'abcd').write_bytes(b'evidence')
    (where.files / 'tmp').mkdir()
    (where.files / 'tmp' / 'upload').write_bytes(b'half')
    where.config_key.write_bytes(b'key-material')
    where.ca.mkdir()
    (where.ca / 'ca.pem').write_text('CERT')
    (where.plugins / 'sample' / '1.0.0').mkdir(parents=True)
    (where.plugins / 'sample' / '1.0.0' / 'plugin.py').write_text('x = 1')

    return where


def rewrite(source: Path, target: Path, change) -> None:
    """
    Copy an archive member by member, letting `change` alter or add members.
    """

    with tarfile.open(source, 'r:gz') as reader, tarfile.open(target, 'w:gz') as writer:
        for member in reader.getmembers():
            data = reader.extractfile(member).read()
            member, data = change(member, data)

            if member is not None:
                member.size = len(data)
                writer.addfile(member, io.BytesIO(data))


def test_round_trip_restores_everything_but_uploads_in_progress(tmp_path: Path) -> None:
    source = installation(tmp_path / 'old')
    archive = tmp_path / 'backup.tar.gz'
    manifest = create_backup(source, archive, '0.2.0', 'a7c3e9f1d2b4')

    assert 'files/tmp/upload' not in manifest.members and 'files/v1/objects/ab/abcd' in manifest.members
    assert verify(archive).revision == 'a7c3e9f1d2b4'

    target = Locations(database=tmp_path / 'new' / 'phantom.db', files=tmp_path / 'new' / 'files', config_key=tmp_path / 'new' / 'config.key', ca=tmp_path / 'new' / 'ca', plugins=tmp_path / 'new' / 'plugins')
    restored, moved = restore_backup(archive, target)

    with closing(sqlite3.connect(target.database)) as connection, connection:
        assert connection.execute('SELECT body FROM notes').fetchall() == [('token=abc',)]

    assert moved == [] and restored.version == '0.2.0'
    assert (target.files / 'v1' / 'objects' / 'ab' / 'abcd').read_bytes() == b'evidence'
    assert not (target.files / 'tmp').exists()
    assert target.config_key.read_bytes() == b'key-material'
    assert (target.ca / 'ca.pem').read_text() == 'CERT'


def test_existing_data_is_refused_then_moved_aside(tmp_path: Path) -> None:
    source = installation(tmp_path / 'old')
    archive = tmp_path / 'backup.tar.gz'
    create_backup(source, archive, '0.2.0', None, with_ca=False)
    target = installation(tmp_path / 'live')

    with pytest.raises(InvalidStateError):
        restore_backup(archive, target)

    _manifest, moved = restore_backup(archive, target, replace=True)

    assert {path.name.split('.before-restore-')[0] for path in moved} == {'phantom.db', 'files', 'config.key', 'plugins'}
    assert all(path.exists() for path in moved)
    assert (target.ca / 'ca.pem').exists()


def test_altered_incomplete_and_unsafe_archives_are_refused(tmp_path: Path) -> None:
    archive = tmp_path / 'backup.tar.gz'
    create_backup(installation(tmp_path / 'old'), archive, '0.2.0', None)

    def tamper(member, data):
        return member, (b'altered' if member.name.endswith('abcd') else data)

    def drop(member, data):
        return (None, data) if member.name == 'keys/config.key' else (member, data)

    def escape(member, data):
        if member.name == 'manifest.json':
            manifest = json.loads(data)
            manifest['members']['files/../../evil'] = {'sha256': '0' * 64, 'size': 1}

            return member, json.dumps(manifest).encode()

        if member.name.endswith('abcd'):
            member.name = 'files/../../evil'

        return member, data

    for change in (tamper, drop, escape):
        broken = tmp_path / f'{change.__name__}.tar.gz'
        rewrite(archive, broken, change)
        target = Locations(database=tmp_path / change.__name__ / 'phantom.db', files=tmp_path / change.__name__ / 'files', config_key=tmp_path / change.__name__ / 'config.key', ca=tmp_path / change.__name__ / 'ca', plugins=tmp_path / change.__name__ / 'plugins')

        with pytest.raises(InvalidValueError):
            restore_backup(broken, target)

        assert not target.database.exists()

    assert not (tmp_path.parent / 'evil').exists()


def test_backups_cover_sqlite_only(tmp_path: Path) -> None:
    assert sqlite_path(f'sqlite+aiosqlite:///{(tmp_path / "x.db").as_posix()}') == tmp_path / 'x.db'

    with pytest.raises(InvalidValueError):
        sqlite_path('postgresql+asyncpg://phantom@db/phantom')

    with pytest.raises(InvalidStateError):
        create_backup(installation(tmp_path / 'old'), tmp_path / 'old' / 'phantom.db', '0.2.0', None)


def test_plugins_and_awkward_paths_survive_a_round_trip(tmp_path: Path) -> None:
    source, target = installation(tmp_path / '100% of #1'), tmp_path / 'new'
    archive = tmp_path / 'backup.tar.gz'
    create_backup(source, archive, '0.2.0', None)
    restore_backup(archive, Locations(database=target / 'phantom.db', files=target / 'files', config_key=target / 'config.key', ca=target / 'ca', plugins=target / 'plugins'))

    assert (target / 'plugins' / 'sample' / '1.0.0' / 'plugin.py').read_text() == 'x = 1'


def test_a_damaged_file_is_refused_with_a_reason(tmp_path: Path) -> None:
    archive = tmp_path / 'backup.tar.gz'
    create_backup(installation(tmp_path / 'old'), archive, '0.2.0', None)
    whole = archive.read_bytes()

    def list_manifest(member, data):
        return member, (b'[]' if member.name == 'manifest.json' else data)

    def odd_member(member, data):
        return member, (json.dumps({**json.loads(data), 'members': {'files/x': 'no'}}).encode() if member.name == 'manifest.json' else data)

    broken = {'cut': whole[:len(whole) // 2], 'flipped': whole[:200] + bytes([whole[200] ^ 255]) + whole[201:], 'text': b'not a backup', 'empty': b''}

    for name, data in broken.items():
        (tmp_path / name).write_bytes(data)

    for change in (list_manifest, odd_member):
        rewrite(archive, tmp_path / change.__name__, change)

    for name in (*broken, 'list_manifest', 'odd_member', 'missing'):
        with pytest.raises(InvalidValueError):
            verify(tmp_path / name)
