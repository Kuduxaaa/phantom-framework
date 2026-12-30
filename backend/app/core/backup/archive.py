"""
Backup archives of a whole installation (`docs/reference/backup.md`).

An archive is a gzip tar holding:

    manifest.json        format, Phantom version, migration, creation time
                         and the SHA-256 and size of every other member
    database/phantom.db  an online snapshot of the SQLite database
    files/...            the workspace file storage, without uploads in progress
    keys/config.key      the configuration key (encrypted values need it)
    ca/...               the interception CA, unless left out
    plugins/...          the installed plugin packages

A snapshot is consistent while Phantom runs: the database is copied with
SQLite's backup API and stored file contents never change once placed.
Restoring checks every member against the manifest before anything is
written, refuses absolute paths, parent segments, links and devices,
and never replaces existing data unless asked to; what it replaces is
moved aside, not deleted.
"""

import hashlib
import io
import json
import os
import shutil
import sqlite3
import tarfile
import tempfile
import time
import zlib

from contextlib import closing
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
from typing import Dict, Iterator, List, Optional, Tuple
from urllib.parse import quote

from app.core.exceptions import InvalidStateError, InvalidValueError


FORMAT = 1

MANIFEST = 'manifest.json'

DATABASE_MEMBER = 'database/phantom.db'

KEY_MEMBER = 'keys/config.key'

CHUNK = 1024 * 1024


@dataclass(frozen=True)
class Locations:
    """
    Where an installation keeps its data.

    Attributes:
        database: SQLite database file.
        files: Workspace file storage root.
        config_key: Configuration key file.
        ca: Interception CA directory.
        plugins: Installed plugin packages.
    """

    database:   Path
    files:      Path
    config_key: Path
    ca:         Path
    plugins:    Path


@dataclass
class Manifest:
    """
    What an archive holds.
    """

    format:     int
    version:    str
    revision:   Optional[str]
    created_at: str
    members:    Dict[str, Dict[str, int | str]] = field(default_factory=dict)
    with_ca:    bool = True

    def to_json(self) -> bytes:
        return json.dumps(self.__dict__, indent=2, sort_keys=True).encode('utf-8')


def sqlite_path(database_url: str) -> Path:
    """
    The file of a SQLite database URL.

    Raises:
        InvalidValueError: The database is not SQLite.
    """

    prefix = database_url.split(':///', 1)

    if not database_url.startswith('sqlite') or len(prefix) != 2 or not prefix[1] or prefix[1] == ':memory:':
        raise InvalidValueError('Backups cover SQLite installations; back up PostgreSQL with pg_dump', details={'database': database_url.split(':', 1)[0]})

    return Path(prefix[1])


def digest(path: Path) -> Tuple[str, int]:
    """
    SHA-256 and size of a file, read in chunks.
    """

    hasher = hashlib.sha256()
    size = 0

    with path.open('rb') as handle:
        for chunk in iter(lambda: handle.read(CHUNK), b''):
            hasher.update(chunk)
            size += len(chunk)

    return hasher.hexdigest(), size


def walk(root: Path, prefix: str, skip: Tuple[str, ...] = ()) -> Iterator[Tuple[str, Path]]:
    """
    Regular files under a directory as (member name, path), links skipped.
    """

    if not root.is_dir():
        return

    for path in sorted(root.rglob('*')):
        relative = path.relative_to(root)

        if relative.parts and relative.parts[0] in skip:
            continue

        if path.is_file() and not path.is_symlink():
            yield f'{prefix}/{relative.as_posix()}', path


def read_only(database: Path) -> sqlite3.Connection:
    """
    Open a SQLite file without being able to change it.
    """

    return sqlite3.connect(f'file:{quote(database.as_posix())}?mode=ro', uri=True)


def snapshot_database(source: Path, target: Path) -> None:
    """
    Copy a SQLite database consistently, even while it is in use.
    """

    if not source.is_file():
        raise InvalidStateError('The database file does not exist', details={'path': str(source)})

    with closing(read_only(source)) as reader, closing(sqlite3.connect(target)) as writer:
        reader.backup(writer)


def create_backup(locations: Locations, output: Path, version: str, revision: Optional[str], with_ca: bool = True) -> Manifest:
    """
    Write a backup archive.

    Args:
        locations: Where the installation keeps its data.
        output: Archive to write; must not exist.
        version: Phantom version.
        revision: Database migration.
        with_ca: Include the interception CA.

    Returns:
        The manifest written.

    Raises:
        InvalidStateError: The output exists or the database is missing.
    """

    if output.exists():
        raise InvalidStateError('The backup file already exists', details={'path': str(output)})

    manifest = Manifest(FORMAT, version, revision, datetime.now(timezone.utc).isoformat(timespec='seconds'), with_ca=with_ca)

    with tempfile.TemporaryDirectory(prefix='phantom-backup-') as scratch:
        snapshot = Path(scratch) / 'phantom.db'
        snapshot_database(locations.database, snapshot)

        members: List[Tuple[str, Path]] = [(DATABASE_MEMBER, snapshot)]
        members += list(walk(locations.files, 'files', skip=('tmp',)))
        members += list(walk(locations.plugins, 'plugins'))

        if locations.config_key.is_file():
            members.append((KEY_MEMBER, locations.config_key))

        if with_ca:
            members += list(walk(locations.ca, 'ca'))

        partial = output.with_name(f'.{output.name}.partial')

        try:
            with tarfile.open(partial, 'w:gz') as archive:
                for name, path in members:
                    sha, size = digest(path)
                    manifest.members[name] = {'sha256': sha, 'size': size}

                manifest_bytes = manifest.to_json()
                info = tarfile.TarInfo(MANIFEST)
                info.size = len(manifest_bytes)
                info.mtime = int(time.time())
                info.mode = 0o600
                archive.addfile(info, io.BytesIO(manifest_bytes))

                for name, path in members:
                    info = archive.gettarinfo(str(path), arcname=name)
                    info.mode = 0o600
                    info.uid = info.gid = 0
                    info.uname = info.gname = ''

                    with path.open('rb') as handle:
                        archive.addfile(info, handle)

            os.chmod(partial, 0o600)
            os.replace(partial, output)

        finally:
            partial.unlink(missing_ok=True)

    return manifest


def safe_member(name: str) -> PurePosixPath:
    """
    A member name that stays inside the archive's own layout.

    Raises:
        InvalidValueError: Absolute, with parent segments, or outside the
            known top-level folders.
    """

    path = PurePosixPath(name)

    if path.is_absolute() or '..' in path.parts or '\\' in name or not path.parts:
        raise InvalidValueError('The archive holds an unsafe path', details={'member': name})

    if name != MANIFEST and path.parts[0] not in ('database', 'files', 'keys', 'ca', 'plugins'):
        raise InvalidValueError('The archive holds an unknown path', details={'member': name})

    return path


def read_manifest(archive: tarfile.TarFile) -> Manifest:
    """
    The manifest of an archive.

    Raises:
        InvalidValueError: Missing, unreadable or of another format.
    """

    try:
        member = archive.getmember(MANIFEST)
        handle = archive.extractfile(member)
        data = json.loads(handle.read() if handle else b'')

    except (KeyError, ValueError) as error:
        raise InvalidValueError('This is not a Phantom backup: the manifest is missing or unreadable') from error

    if not isinstance(data, dict):
        raise InvalidValueError('This is not a Phantom backup: the manifest is missing or unreadable')

    if data.get('format') != FORMAT:
        raise InvalidValueError('This backup was written by a different format version', details={'format': data.get('format')})

    try:
        manifest = Manifest(**data)
        intact = all(isinstance(entry['sha256'], str) and isinstance(entry['size'], int) for entry in manifest.members.values())

    except (TypeError, KeyError, AttributeError) as error:
        raise InvalidValueError('The manifest of this backup is damaged') from error

    if not intact:
        raise InvalidValueError('The manifest of this backup is damaged')

    return manifest


def verify(path: Path) -> Manifest:
    """
    Check an archive without writing anything (see `check_members`).

    Raises:
        InvalidValueError: The archive is missing, damaged, unsafe,
            incomplete or altered.
    """

    try:
        with tarfile.open(path, 'r:gz') as archive:
            return check_members(archive)

    except FileNotFoundError as error:
        raise InvalidValueError('There is no such backup file', details={'path': str(path)}) from error

    except (tarfile.TarError, zlib.error, EOFError, OSError) as error:
        raise InvalidValueError('The backup file is damaged or cannot be read', details={'path': str(path)}) from error


def check_members(archive: tarfile.TarFile) -> Manifest:
    """
    Check that every member is a regular file with a safe name, listed in
    the manifest with a matching SHA-256 and size, and that every listed
    member is present.

    Raises:
        InvalidValueError: The archive is unsafe, incomplete or altered.
    """

    manifest = read_manifest(archive)
    seen = set()

    for member in archive.getmembers():
        safe_member(member.name)

        if member.name == MANIFEST:
            continue

        if not member.isreg():
            raise InvalidValueError('The archive holds a link or a special file', details={'member': member.name})

        expected = manifest.members.get(member.name)

        if expected is None:
            raise InvalidValueError('The archive holds a file its manifest does not list', details={'member': member.name})

        handle = archive.extractfile(member)
        hasher = hashlib.sha256()
        size = 0

        for chunk in iter(lambda: handle.read(CHUNK), b''):
            hasher.update(chunk)
            size += len(chunk)

        if hasher.hexdigest() != expected['sha256'] or size != expected['size']:
            raise InvalidValueError('A file in the backup does not match its checksum', details={'member': member.name})

        seen.add(member.name)

    missing = sorted(set(manifest.members) - seen)

    if missing:
        raise InvalidValueError('Files listed in the backup are missing from it', details={'members': missing[:20]})

    if DATABASE_MEMBER not in seen:
        raise InvalidValueError('The backup holds no database')

    return manifest


def occupied(locations: Locations) -> List[str]:
    """
    Which of the restore targets already hold data.
    """

    found = []

    if locations.database.exists():
        found.append(str(locations.database))

    if locations.files.is_dir() and any(locations.files.iterdir()):
        found.append(str(locations.files))

    return found


SQLITE_LOGS = ('-wal', '-shm')


def move_aside(path: Path, stamp: str) -> Optional[Path]:
    """
    Rename an existing file or directory out of the way; an empty
    directory is simply removed. A database's write-ahead log goes with
    it: left behind, it would be read into the restored database.
    """

    if not path.exists():
        return None

    if path.is_dir() and not any(path.iterdir()):
        path.rmdir()

        return None

    target = path.with_name(f'{path.name}.before-restore-{stamp}')
    path.rename(target)

    for suffix in SQLITE_LOGS:
        log = path.with_name(path.name + suffix)

        if log.is_file():
            log.rename(target.with_name(target.name + suffix))

    return target


def restore_backup(path: Path, locations: Locations, replace: bool = False) -> Tuple[Manifest, List[Path]]:
    """
    Restore an archive into an installation's locations. Stop Phantom
    first: a running backend keeps the database open.

    Args:
        path: The archive.
        locations: Where to restore.
        replace: Move existing data aside instead of refusing.

    Returns:
        The manifest and what was moved aside.

    Raises:
        InvalidValueError: The archive failed verification.
        InvalidStateError: Data exists and `replace` is False.
    """

    manifest = verify(path)
    existing = occupied(locations)

    if existing and not replace:
        raise InvalidStateError('This installation already holds data; restore with replace to move it aside', details={'existing': existing})

    stamp = datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')
    moved: List[Path] = []
    roots = {'database': None, 'files': locations.files, 'keys': None, 'ca': locations.ca, 'plugins': locations.plugins}

    with tempfile.TemporaryDirectory(prefix='phantom-restore-', dir=locations.database.parent if locations.database.parent.exists() else None) as scratch:
        staging = Path(scratch)

        with tarfile.open(path, 'r:gz') as archive:
            for member in archive.getmembers():
                if member.name == MANIFEST:
                    continue

                target = staging.joinpath(*safe_member(member.name).parts)
                target.parent.mkdir(parents=True, exist_ok=True)

                with archive.extractfile(member) as source, target.open('wb') as sink:
                    shutil.copyfileobj(source, sink, CHUNK)

        for item in (locations.database, locations.files) + ((locations.config_key,) if (staging / KEY_MEMBER).exists() else ()) + ((locations.ca,) if manifest.with_ca and (staging / 'ca').exists() else ()) + ((locations.plugins,) if (staging / 'plugins').exists() else ()):
            aside = move_aside(item, stamp)

            if aside is not None:
                moved.append(aside)

        locations.database.parent.mkdir(parents=True, exist_ok=True)
        shutil.move(str(staging / DATABASE_MEMBER), locations.database)

        for top, root in roots.items():
            source = staging / top

            if root is not None and source.is_dir():
                root.parent.mkdir(parents=True, exist_ok=True)
                shutil.move(str(source), root)

        if (staging / KEY_MEMBER).exists():
            locations.config_key.parent.mkdir(parents=True, exist_ok=True)
            shutil.move(str(staging / KEY_MEMBER), locations.config_key)
            os.chmod(locations.config_key, 0o600)

    if not locations.files.exists():
        locations.files.mkdir(parents=True)

    return manifest, moved
