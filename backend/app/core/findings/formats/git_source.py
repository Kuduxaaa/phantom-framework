"""
A project's source code fetched from a Git repository over HTTPS or
SSH, read as a zip exactly like an uploaded one (`source.py`): one
commit, tag or branch, nothing else of the repository's history. The
ref is also resolved to the one commit it names at the time of the
fetch, so a finding read from this code can cite that commit alongside
its file and line, even when the ref given was a branch that can move.

The repository is cloned bare (no working tree) into a throwaway
directory and deleted once its archive is read; no hook, build script or
other file of it is ever run. A size cap and a timeout bound a hostile or
oversized repository. An HTTPS credential is sent only as an HTTP Basic
header on the Git commands themselves, never placed on the command
line, in the URL or in the cloned repository's own stored
configuration. An SSH private key is written to a throwaway file for
the one `git`/`ssh` call that needs it and deleted straight after.

Over SSH, the host's key is never accepted on trust: the first check of
a source fetches it directly with `ssh-keyscan` and that exact line is
what every later check must still see, so a host key that changes
underneath a saved source — a sign of a replaced host or a
machine-in-the-middle, not routine maintenance — is refused rather than
silently re-trusted.
"""

import asyncio
import base64
import hashlib
import os
import re
import shlex
import stat
import subprocess
import tempfile

from pathlib import Path
from typing import Dict, Optional, Tuple
from urllib.parse import urlsplit

from app.core.exceptions import InvalidValueError


CLONE_TIMEOUT = 180

ARCHIVE_TIMEOUT = 60

KEYSCAN_TIMEOUT = 20

MAX_CLONE_BYTES = 500 * 1_048_576

KEY_TYPES = ('ssh-ed25519', 'ecdsa-sha2-nistp256', 'ecdsa-sha2-nistp384', 'ecdsa-sha2-nistp521', 'ssh-rsa')
"""Preference order when a host offers more than one key type."""

SCP_STYLE = re.compile(r'^(?:[\w.\-]+@)?([A-Za-z0-9][A-Za-z0-9.\-]+):(?!:)(.+)$')
"""`[user@]host:path`, the way `git clone` itself accepts an SSH remote
without a scheme. The host needs 2+ characters so a Windows drive
letter (`C:\\x`) never matches, and the path may not start with a
second colon, which excludes `ext::...`-style remote-helper syntax."""


def transport(url: str) -> str:
    """
    `'https'` or `'ssh'`.

    Raises:
        InvalidValueError: Neither: `file://`, `ext::` and the like are
            refused here, before anything is read from the URL.
    """

    if url.startswith('https://') and urlsplit(url).hostname:
        return 'https'

    if url.startswith('ssh://') and urlsplit(url).hostname:
        return 'ssh'

    if '://' not in url and SCP_STYLE.match(url):
        return 'ssh'

    raise InvalidValueError('A repository is fetched over HTTPS or SSH only', details={'url': url})


def checked_url(url: str) -> str:
    """
    Raises:
        InvalidValueError: Not a URL `transport` reads.
    """

    transport(url)

    return url


def is_ssh_shaped(url: str) -> bool:
    """
    Whether `url` is an SSH URL or `[user@]host:path` remote, with no
    opinion on whether it should be reached at all (`transport` decides
    that): the seam `clone_and_archive` is tested through passes a bare
    local path or a `file://` URI, neither of which this ever matches.
    """

    return url.startswith('ssh://') or ('://' not in url and bool(SCP_STYLE.match(url)))


def ssh_endpoint(url: str) -> Tuple[str, int]:
    """
    `(host, port)` an SSH URL or `[user@]host:path` remote reaches, for
    `ssh-keyscan` and the known_hosts entry it is checked against. scp
    syntax has no way to name a port, so it is always 22 there.
    """

    if url.startswith('ssh://'):
        parts = urlsplit(url)

        return str(parts.hostname), parts.port or 22

    match = SCP_STYLE.match(url)

    return match.group(1), 22


def fingerprint(host_key_line: str) -> str:
    """
    The `SHA256:...` fingerprint of a known_hosts line, the way
    `ssh-keygen -l` prints one, to show the user what was pinned.
    """

    fields = host_key_line.split()
    key = base64.b64decode(fields[-1] if len(fields) >= 3 else fields[1])
    digest = base64.b64encode(hashlib.sha256(key).digest()).decode().rstrip('=')

    return f'SHA256:{digest}'


def basic_header(auth: Tuple[str, str]) -> str:
    username, token = auth

    return f'http.extraHeader=Authorization: Basic {base64.b64encode(f"{username}:{token}".encode()).decode()}'


def directory_bytes(path: Path) -> int:
    return sum(entry.stat().st_size for entry in path.rglob('*') if entry.is_file())


async def run_git(args: list, cwd: Optional[str] = None, timeout: float = CLONE_TIMEOUT, extra_env: Optional[Dict[str, str]] = None) -> bytes:
    """
    Run a `git` command with no prompts and no access to the user's own
    configuration, returning its stdout.

    A worker thread, not `asyncio.create_subprocess_exec`: on Windows
    that call needs a Proactor event loop, and uvicorn runs its worker
    on a Selector one whenever it reloads or has more than one worker,
    which is how this project's own dev server starts by default.

    Raises:
        InvalidValueError: It failed, or took longer than `timeout`.
    """

    env = {**os.environ, 'GIT_TERMINAL_PROMPT': '0', 'GIT_ASKPASS': 'echo', 'GIT_CONFIG_NOSYSTEM': '1', 'GIT_CONFIG_GLOBAL': os.devnull, **(extra_env or {})}

    try:
        result = await asyncio.to_thread(subprocess.run, ['git', *args], cwd=cwd, env=env, capture_output=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        raise InvalidValueError('The repository took too long to reach or read')

    if result.returncode != 0:
        raise InvalidValueError(f'git could not do this: {result.stderr.decode("utf-8", "replace").strip()[:300]}')

    return result.stdout


async def scan_host_key(host: str, port: int) -> str:
    """
    One known_hosts line for `host`, the strongest key type it offers.

    Raises:
        InvalidValueError: The host could not be reached, or offered no
            key `ssh-keyscan` understands.
    """

    try:
        result = await asyncio.to_thread(subprocess.run, ['ssh-keyscan', '-T', str(KEYSCAN_TIMEOUT), '-p', str(port), host], capture_output=True, timeout=KEYSCAN_TIMEOUT + 10)
    except (subprocess.TimeoutExpired, FileNotFoundError) as error:
        raise InvalidValueError(f'Could not reach "{host}" to read its SSH host key: {error}', details={'host': host}) from error

    offered = {line.split()[-2]: line for line in result.stdout.decode('utf-8', 'replace').splitlines() if line and not line.startswith('#') and len(line.split()) >= 3}

    for key_type in KEY_TYPES:
        if key_type in offered:
            return offered[key_type].strip()

    raise InvalidValueError(f'"{host}" did not offer an SSH host key', details={'host': host})


def known_hosts_file(tmp: str, host_key_line: str) -> str:
    path = os.path.join(tmp, 'known_hosts')

    with open(path, 'w', encoding='utf-8') as file:
        file.write(host_key_line + '\n')

    return path


def private_key_file(tmp: str, private_key: str) -> str:
    path = os.path.join(tmp, 'id')

    with open(path, 'w', encoding='utf-8', newline='\n') as file:
        file.write(private_key.rstrip('\n') + '\n')

    os.chmod(path, stat.S_IRUSR | stat.S_IWUSR)
    # A no-op on Windows beyond the read-only bit; `tmp` already sits under
    # the service account's own profile there, which is the real boundary.

    return path


async def ssh_env(tmp: str, url: str, private_key: Optional[str], host_key: Optional[str]) -> Tuple[Dict[str, str], Optional[str]]:
    """
    `(extra_env, new_host_key)`: `GIT_SSH_COMMAND` pinned to `host_key`,
    or to a key fetched now and returned to be saved when there is none
    yet.

    Raises:
        InvalidValueError: The host could not be reached to read its
            key.
    """

    host, port = ssh_endpoint(url)
    pinned = host_key or await scan_host_key(host, port)
    known_hosts = known_hosts_file(tmp, pinned)

    # Options given on the command line are read before any config file and
    # win over a matching entry there, so the user's own ~/.ssh/config
    # cannot loosen what is pinned here; no need to also blank it out. Both
    # known_hosts keywords point at the one file this just wrote, so there
    # is nowhere else a key could be read from or matched against.
    command = ['ssh', '-p', str(port), '-o', 'BatchMode=yes', '-o', 'IdentitiesOnly=yes', '-o', 'StrictHostKeyChecking=yes',
               '-o', f'UserKnownHostsFile={known_hosts}', '-o', f'GlobalKnownHostsFile={known_hosts}']

    if private_key:
        command += ['-i', private_key_file(tmp, private_key)]

    # git always runs GIT_SSH_COMMAND through its own bundled sh, on every
    # OS, so it is quoted as a POSIX shell command line, never a Windows one.
    return {'GIT_SSH_COMMAND': ' '.join(shlex.quote(part) for part in command)}, (None if host_key else pinned)


async def fetch_archive(url: str, ref: str, auth: Optional[Tuple[str, str]] = None, ssh_key: Optional[str] = None, host_key: Optional[str] = None) -> Tuple[bytes, Optional[str], str]:
    """
    `(zip bytes of one ref, a newly pinned host key or None, the exact
    commit that ref resolved to)`.

    Raises:
        InvalidValueError: Not an HTTPS or SSH URL, the repository or
            ref could not be read, the repository is larger than the
            cap, or (SSH) the host could not be reached or its key does
            not match `host_key`.
    """

    transport(url)

    return await clone_and_archive(url, ref, auth, ssh_key, host_key)


async def clone_and_archive(url: str, ref: str, auth: Optional[Tuple[str, str]] = None, ssh_key: Optional[str] = None, host_key: Optional[str] = None) -> Tuple[bytes, Optional[str], str]:
    """
    The Git mechanics behind `fetch_archive`, without its transport
    gate: a lower-level seam so the gate can be tested in isolation and
    this can be tested against a local, offline repository.

    Raises:
        InvalidValueError: The repository or ref could not be read, the
            repository is larger than the cap, or (SSH) the host could
            not be reached or its key does not match `host_key`.
    """

    header = [] if auth is None else ['-c', basic_header(auth)]
    new_host_key: Optional[str] = None

    with tempfile.TemporaryDirectory(prefix='phantom-code-source-') as tmp:
        extra_env: Dict[str, str] = {}

        if is_ssh_shaped(url):
            extra_env, new_host_key = await ssh_env(tmp, url, ssh_key, host_key)

        clone_dir = Path(tmp) / 'repo.git'

        await run_git([*header, 'clone', '--bare', '--quiet', '--', url, str(clone_dir)], timeout=CLONE_TIMEOUT, extra_env=extra_env)

        if directory_bytes(clone_dir) > MAX_CLONE_BYTES:
            raise InvalidValueError('The repository is larger than 500 MB', details={'url': url})

        try:
            # A symbolic ref (a branch or an annotated tag) is resolved to
            # the one commit it names right alongside the archive read, so
            # both fail together with the same "not a ref" message, and a
            # finding from this check can cite exactly what was read rather
            # than the name the user typed, which can move later.
            commit = (await run_git(['-C', str(clone_dir), 'rev-parse', '--verify', f'{ref}^{{commit}}'], timeout=ARCHIVE_TIMEOUT)).decode().strip()
            data = await run_git(['-C', str(clone_dir), 'archive', '--format=zip', '--', ref], timeout=ARCHIVE_TIMEOUT)
        except InvalidValueError as error:
            raise InvalidValueError(f'"{ref}" is not a branch, tag or commit of this repository', details={'ref': ref}) from error

    if not data:
        raise InvalidValueError('The archive came back empty', details={'ref': ref})

    return data, new_host_key, commit
