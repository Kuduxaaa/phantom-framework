"""
Paths, patterns and edits of the sandbox workspace
(`docs/guides/agent-sandbox.md`). Pure: nothing here touches a file.
"""

import posixpath
import re

from app.core.exceptions import InvalidValueError
from app.core.sandbox_tools import WORKDIR


def workspace_path(value: str) -> str:
    """
    A path as the agent gave it, as a full path in the workspace.

    Raises:
        InvalidValueError: It leaves the workspace or cannot be a path.
    """

    if '\0' in value or '\n' in value:
        raise InvalidValueError('The path is not valid', details={'field': 'path'})

    path = posixpath.normpath(posixpath.join(WORKDIR, value.strip()))

    if path != WORKDIR and not path.startswith(f'{WORKDIR}/'):
        raise InvalidValueError(f'{value} is outside {WORKDIR}', details={'field': 'path'})

    return path


def relative(path: str) -> str:
    """
    A full path as it is shown: from the workspace.
    """

    return posixpath.relpath(path, WORKDIR)


def file_pattern(pattern: str) -> re.Pattern:
    """
    A file pattern as an expression over a path: `*` and `?` stay within a
    folder, `**` crosses folders, `{a,b}` is either. A pattern without a
    slash is matched in every folder.

    Raises:
        InvalidValueError: The braces do not close.
    """

    text = pattern if '/' in pattern else f'**/{pattern}'
    found, depth, index = [], 0, 0

    while index < len(text):
        mark = text[index]

        if text.startswith('**/', index):
            found.append('(?:[^/]+/)*')
            index += 3
            continue

        if text.startswith('**', index):
            found.append('.*')
            index += 2
            continue

        if mark == '{':
            depth += 1
        elif mark == '}':
            depth -= 1

        if depth < 0:
            break

        found.append({'*': '[^/]*', '?': '[^/]', '{': '(?:', '}': ')'}.get(mark) or ('|' if mark == ',' and depth else re.escape(mark)))
        index += 1

    if depth:
        raise InvalidValueError('The braces of the pattern do not match', details={'field': 'pattern'})

    return re.compile(''.join(found), re.DOTALL)


def replaced(text: str, old: str, new: str, everywhere: bool) -> str:
    """
    A text with one passage replaced.

    Raises:
        InvalidValueError: The passage is not there, or is there more than
            once and only one was meant.
    """

    if old == new:
        raise InvalidValueError('old_text and new_text are the same', details={'field': 'new_text'})

    count = text.count(old)

    if not count:
        raise InvalidValueError('old_text is not in the file. Read the file and copy the passage exactly', details={'field': 'old_text'})

    if count > 1 and not everywhere:
        raise InvalidValueError(f'old_text is in the file {count} times. Give more of the text around it, or set replace_all', details={'field': 'old_text', 'count': count})

    return text.replace(old, new)
