"""
Safe file names and paths.

A file name is metadata, never a filesystem path: contents are stored by
checksum (`storage`), so a name cannot steer where bytes go. Names are
still held to the rules of every common filesystem, because downloads
and exports write them to the user's disk: Unicode NFC, no separators or
characters Windows refuses, no control, format or bidirectional
override characters (which can disguise `exe.txt` as `txt.exe`), no
reserved device names, at most 255 UTF-8 bytes.

A path (`Evidence/login/request.txt`) names folders of the workspace's tree
by name. It is always relative: absolute paths, drive letters,
backslashes and `.` or `..` segments are refused before any lookup.
"""

import re
import unicodedata

from typing import List

from app.core.exceptions import InvalidValueError
from app.core.files.limits import MAX_EXTENSION_CHARS, MAX_NAME_BYTES, MAX_NAME_INPUT_CHARS


FORBIDDEN_CHARACTERS = frozenset('<>:"/\\|?*')

FORBIDDEN_CATEGORIES = frozenset({'Cc', 'Cf', 'Cs', 'Zl', 'Zp'})
"""
Control, format (zero-width and bidirectional overrides), surrogate and
line or paragraph separator characters.
"""

RESERVED_STEMS = frozenset({
    'con', 'prn', 'aux', 'nul',
    *(f'com{number}' for number in range(1, 10)),
    *(f'lpt{number}' for number in range(1, 10)),
})

DRIVE = re.compile(r'^[A-Za-z]:')


def refuse(message: str, field: str) -> InvalidValueError:
    """
    The error of a refused name or path.
    """

    return InvalidValueError(message, details={'field': field})


def clean_name(raw: str, field: str = 'name') -> str:
    """
    A file or folder name, normalised and checked.

    Args:
        raw: Name as sent.
        field: Field reported in the error.

    Returns:
        The name in Unicode NFC without surrounding whitespace.

    Raises:
        InvalidValueError: The name cannot be a file name.
    """

    if len(raw) > MAX_NAME_INPUT_CHARS:
        raise refuse(f'A name may hold at most {MAX_NAME_BYTES} bytes', field)

    name = unicodedata.normalize('NFC', raw).strip()

    if not name:
        raise refuse('A name cannot be empty', field)

    if name in ('.', '..'):
        raise refuse('A name cannot be "." or ".."', field)

    for character in name:
        if character in FORBIDDEN_CHARACTERS:
            raise refuse(f'Names cannot contain {character!r}; folders are chosen with folder_id or path', field)

        if unicodedata.category(character) in FORBIDDEN_CATEGORIES:
            raise refuse('Names cannot contain control, format or direction override characters', field)

    if name.endswith('.'):
        raise refuse('A name cannot end with a dot', field)

    if len(name.encode('utf-8')) > MAX_NAME_BYTES:
        raise refuse(f'A name may hold at most {MAX_NAME_BYTES} bytes of UTF-8', field)

    if name.split('.', 1)[0].rstrip().lower() in RESERVED_STEMS:
        raise refuse(f'"{name}" is a reserved device name on Windows', field)

    return name


def name_key(name: str) -> str:
    """
    The comparison key of a name: names are unique per folder,
    ignoring case.
    """

    return unicodedata.normalize('NFC', name.casefold())


def extension(name: str) -> str:
    """
    The lower-case extension of a name without the dot; '' for none and
    for dot files such as `.env`.
    """

    stem, dot, suffix = name.rpartition('.')

    if not dot or not stem:
        return ''

    return suffix.lower()[:MAX_EXTENSION_CHARS]


def stem(name: str) -> str:
    """
    A name without its extension.
    """

    suffix = extension(name)

    return name[:-(len(suffix) + 1)] if suffix else name


def split_path(path: str, field: str = 'path') -> List[str]:
    """
    The segments of a relative path, each a checked name.

    Args:
        path: Path such as `Evidence/login/request.txt`.
        field: Field reported in the error.

    Returns:
        Folder names followed by the file name.

    Raises:
        InvalidValueError: The path is absolute, uses backslashes or a
            drive letter, or has an empty, `.` or `..` segment.
    """

    if len(path) > MAX_NAME_INPUT_CHARS * 4:
        raise refuse('The path is too long', field)

    if path.startswith('/') or '\\' in path or DRIVE.match(path):
        raise refuse('Paths are relative to the workspace, use "/" and have no drive letter', field)

    segments = unicodedata.normalize('NFC', path).split('/')

    if any(segment.strip() in ('', '.', '..') for segment in segments):
        raise refuse('Path segments cannot be empty, "." or ".."', field)

    return [clean_name(segment, field) for segment in segments]


def copy_name(name: str, number: int) -> str:
    """
    The name of a copy: `report copy.txt`, then `report copy 2.txt`.
    """

    suffix = extension(name)
    base = stem(name)
    label = 'copy' if number == 1 else f'copy {number}'
    candidate = f'{base} {label}'

    return f'{candidate}.{name.rsplit(".", 1)[1]}' if suffix else candidate
