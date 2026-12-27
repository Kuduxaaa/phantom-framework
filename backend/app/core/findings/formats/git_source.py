"""
A project's source code fetched from a Git repository over HTTPS, read as
a zip exactly like an uploaded one (`source.py`): one commit, tag or
branch, nothing else of the repository's history.

The repository is cloned bare (no working tree) into a throwaway
directory and deleted once its archive is read; no hook, build script or
other file of it is ever run. A size cap and a timeout bound a hostile or
oversized repository. A credential, when given, is sent only as an HTTP
Basic header on the Git commands themselves, never placed on the command
line, in the URL or in the cloned repository's own stored configuration.
"""

import asyncio
import base64
import os
import tempfile

from pathlib import Path
from typing import Optional, Tuple
from urllib.parse import urlsplit

from app.core.exceptions import InvalidValueError


CLONE_TIMEOUT = 180

ARCHIVE_TIMEOUT = 60

MAX_CLONE_BYTES = 500 * 1_048_576


def basic_header(auth: Tuple[str, str]) -> str:
    username, token = auth

    return f'http.extraHeader=Authorization: Basic {base64.b64encode(f"{username}:{token}".encode()).decode()}'


def checked_url(url: str) -> str:
    """
    Raises:
        InvalidValueError: Not an HTTPS URL with a host.
    """

    parts = urlsplit(url)

    if parts.scheme != 'https' or not parts.hostname:
        raise InvalidValueError('A repository is fetched over HTTPS only', details={'url': url})

    return url


def directory_bytes(path: Path) -> int:
    return sum(entry.stat().st_size for entry in path.rglob('*') if entry.is_file())


async def run_git(args: list, cwd: Optional[str] = None, timeout: float = CLONE_TIMEOUT) -> bytes:
    """
    Run a `git` command with no prompts and no access to the user's own
    configuration, returning its stdout.

    Raises:
        InvalidValueError: It failed, or took longer than `timeout`.
    """

    env = {**os.environ, 'GIT_TERMINAL_PROMPT': '0', 'GIT_ASKPASS': 'echo', 'GIT_CONFIG_NOSYSTEM': '1', 'GIT_CONFIG_GLOBAL': os.devnull}

    process = await asyncio.create_subprocess_exec(
        'git', *args, cwd=cwd, env=env,
        stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
    )

    try:
        stdout, stderr = await asyncio.wait_for(process.communicate(), timeout=timeout)
    except asyncio.TimeoutError:
        process.kill()
        await process.wait()
        raise InvalidValueError('The repository took too long to reach or read')

    if process.returncode != 0:
        raise InvalidValueError(f'git could not do this: {stderr.decode("utf-8", "replace").strip()[:300]}')

    return stdout


async def fetch_archive(url: str, ref: str, auth: Optional[Tuple[str, str]] = None) -> bytes:
    """
    Zip bytes of one ref of a Git repository.

    Raises:
        InvalidValueError: Not an HTTPS URL, the repository or ref could
            not be read, or the repository is larger than the cap.
    """

    return await clone_and_archive(checked_url(url), ref, auth)


async def clone_and_archive(url: str, ref: str, auth: Optional[Tuple[str, str]] = None) -> bytes:
    """
    The Git mechanics behind `fetch_archive`, without its HTTPS-only
    gate: a lower-level seam so the gate can be tested in isolation and
    this can be tested against a local, offline repository.

    Raises:
        InvalidValueError: The repository or ref could not be read, or
            the repository is larger than the cap.
    """

    header = [] if auth is None else ['-c', basic_header(auth)]

    with tempfile.TemporaryDirectory(prefix='phantom-code-source-') as tmp:
        clone_dir = Path(tmp) / 'repo.git'

        await run_git([*header, 'clone', '--bare', '--quiet', '--', url, str(clone_dir)], timeout=CLONE_TIMEOUT)

        if directory_bytes(clone_dir) > MAX_CLONE_BYTES:
            raise InvalidValueError('The repository is larger than 500 MB', details={'url': url})

        try:
            data = await run_git(['-C', str(clone_dir), 'archive', '--format=zip', '--', ref], timeout=ARCHIVE_TIMEOUT)
        except InvalidValueError as error:
            raise InvalidValueError(f'"{ref}" is not a branch, tag or commit of this repository', details={'ref': ref}) from error

    if not data:
        raise InvalidValueError('The archive came back empty', details={'ref': ref})

    return data
