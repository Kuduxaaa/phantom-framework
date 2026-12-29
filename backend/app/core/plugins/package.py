"""
Plugin packages: a zip with `phantom-plugin.json` and Python files.

A package is untrusted until it has been read here. Limits keep a hostile
archive small (size, entry count, unpacked size, compression ratio);
names that leave the package, links, and anything but plain files in the
allowed kinds are refused; compiled Python (`__pycache__`, `.pyc`) is
skipped. The digest is the SHA-256 of the archive, so the interface can
show exactly what was installed.
"""

import hashlib
import io
import json
import lzma
import shutil
import stat
import zipfile
import zlib

from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Dict

from pydantic import ValidationError

from app.core.plugins.manifest import Manifest


MANIFEST = 'phantom-plugin.json'
MAX_ARCHIVE = 5 * 1_048_576
MAX_UNPACKED = 20 * 1_048_576
MAX_FILES = 200
MAX_RATIO = 100
SUFFIXES = {'.py', '.json', '.md', '.txt', '.csv', '.xml', '.yaml', '.yml', '.toml', '.cfg'}
NAMES = {'LICENSE', 'NOTICE', 'README'}


class PackageError(ValueError):
    """
    The package cannot be installed; the message says why.
    """


@dataclass(frozen=True)
class Package:
    """
    A checked package.

    Attributes:
        manifest: The validated manifest.
        files: Relative path -> contents.
        digest: SHA-256 of the archive.
        size: Archive size in bytes.
    """

    manifest: Manifest
    files: Dict[str, bytes]
    digest: str
    size: int


def _path(name: str) -> str:
    """
    A safe relative path inside the package, or PackageError.
    """

    path = PurePosixPath(name)

    if path.is_absolute() or '\\' in name or any(part in ('', '.', '..') for part in path.parts) or ':' in name:
        raise PackageError(f'{name!r} leaves the package')

    if path.suffix.lower() not in SUFFIXES and path.name not in NAMES:
        raise PackageError(f'{name!r}: only Python, text and data files are allowed')

    if any(part.startswith('.') for part in path.parts):
        raise PackageError(f'{name!r}: hidden files are not allowed')

    return path.as_posix()


def _compiled(name: str) -> bool:
    """
    Compiled Python a developer's folder often carries: skipped, never
    unpacked, so only the source in the package can run.
    """

    return '__pycache__' in name.split('/') or name.endswith(('.pyc', '.pyo'))


def _strip_root(files: Dict[str, bytes]) -> Dict[str, bytes]:
    """
    A zip of a folder: drop the single top folder around the manifest.
    """

    if MANIFEST in files:
        return files

    roots = {name.split('/', 1)[0] for name in files}

    if len(roots) == 1 and all('/' in name for name in files):
        root = roots.pop()

        return {name[len(root) + 1:]: data for name, data in files.items()}

    return files


def _refuse_clashes(files: Dict[str, bytes]) -> None:
    """
    Refuse names that cannot exist side by side: two that differ only in
    letter case, or a file that is also a folder.

    Raises:
        PackageError: Two entries clash.
    """

    taken = {name.casefold(): name for name in files}

    if len(taken) != len(files):
        raise PackageError('two files have names that differ only in letter case')

    for name in files:
        folder = name.casefold().rpartition('/')[0]

        while folder:
            if folder in taken:
                raise PackageError(f'{taken[folder]!r} is both a file and a folder')

            folder = folder.rpartition('/')[0]


def read_package(data: bytes) -> Package:
    """
    Check a package archive and read its manifest.

    Raises:
        PackageError: Too large, not a zip, an unsafe entry, or a missing
            or invalid manifest.
    """

    if len(data) > MAX_ARCHIVE:
        raise PackageError(f'the package is larger than {MAX_ARCHIVE // 1_048_576} MiB')

    try:
        archive = zipfile.ZipFile(io.BytesIO(data))

    except zipfile.BadZipFile as error:
        raise PackageError('the package is not a zip archive') from error

    files: Dict[str, bytes] = {}
    unpacked = 0

    with archive:
        entries = [entry for entry in archive.infolist() if not entry.is_dir() and not _compiled(entry.filename)]

        if len(entries) > MAX_FILES:
            raise PackageError(f'the package has more than {MAX_FILES} files')

        for entry in entries:
            mode = entry.external_attr >> 16

            if stat.S_IFMT(mode) and not stat.S_ISREG(mode):
                raise PackageError(f'{entry.filename!r} is not a plain file')

            name = _path(entry.filename)
            unpacked += entry.file_size

            if unpacked > MAX_UNPACKED:
                raise PackageError(f'the package unpacks to more than {MAX_UNPACKED // 1_048_576} MiB')

            if entry.compress_size and entry.file_size / entry.compress_size > MAX_RATIO:
                raise PackageError(f'{name!r} is compressed suspiciously well')

            try:
                content = archive.read(entry)

            except (zipfile.BadZipFile, zlib.error, lzma.LZMAError, EOFError, OSError, RuntimeError) as error:
                raise PackageError(f'{name!r} cannot be unpacked') from error

            if len(content) != entry.file_size:
                raise PackageError(f'{name!r} does not match its declared size')

            files[name] = content

    files = _strip_root(files)
    _refuse_clashes(files)

    if MANIFEST not in files:
        raise PackageError(f'{MANIFEST} is missing')

    try:
        manifest = Manifest.model_validate(json.loads(files[MANIFEST]))

    except (ValueError, ValidationError, RecursionError) as error:
        raise PackageError(f'{MANIFEST} is invalid: {_reason(error)}') from error

    if manifest.entry not in files:
        raise PackageError(f'the entry file {manifest.entry} is missing')

    return Package(manifest, files, hashlib.sha256(data).hexdigest(), len(data))


def _reason(error: Exception) -> str:
    """
    A short, readable validation message.
    """

    if isinstance(error, ValidationError):
        first = error.errors()[0]
        where = '.'.join(str(part) for part in first['loc'])

        return f'{where}: {first["msg"]}' if where else first['msg']

    return str(error)


def unpack(package: Package, folder: Path) -> None:
    """
    Write the package's files into a new folder (replacing one left by
    an interrupted install).
    """

    if folder.exists():
        shutil.rmtree(folder)

    folder.mkdir(parents=True, mode=0o700)

    for name, content in package.files.items():
        target = folder / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(content)
