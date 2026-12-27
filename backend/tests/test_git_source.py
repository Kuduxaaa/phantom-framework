"""
Fetching one ref of a Git repository as a zip (`git_source.py`): a real,
local, offline repository proves the clone and archive mechanics; the
HTTPS-only gate is proven separately, with no repository needed.
"""

import subprocess

import pytest

from app.core.exceptions import InvalidValueError
from app.core.findings.formats.git_source import checked_url, clone_and_archive, fetch_archive
from app.core.findings.formats.source import read_source


def run(*args: str, cwd) -> None:
    subprocess.run(['git', *args], cwd=cwd, check=True, capture_output=True)


@pytest.fixture
def repo(tmp_path):
    """
    A local repository with two commits on `main`, the first holding a
    secret removed by the second.
    """

    work = tmp_path / 'work'
    work.mkdir()
    run('init', '-q', '-b', 'main', cwd=work)
    run('config', 'user.email', 'a@example.com', cwd=work)
    run('config', 'user.name', 'a', cwd=work)

    (work / 'config.py').write_text("AWS = 'AKIAQ7RT2MZX9WLB4KPD'\n")
    run('add', '.', cwd=work)
    run('commit', '-q', '-m', 'first', cwd=work)
    first = subprocess.run(['git', 'rev-parse', 'HEAD'], cwd=work, check=True, capture_output=True, text=True).stdout.strip()

    (work / 'config.py').write_text("AWS = None\n")
    run('commit', '-q', '-am', 'removed the key', cwd=work)
    run('tag', 'v1', cwd=work)

    return {'uri': work.as_uri(), 'first': first}


async def test_a_branch_a_tag_and_a_commit_are_each_read(repo: dict) -> None:
    head = read_source(await clone_and_archive(repo['uri'], 'main'))
    assert head.rows == []

    tagged = read_source(await clone_and_archive(repo['uri'], 'v1'))
    assert tagged.rows == []

    first = read_source(await clone_and_archive(repo['uri'], repo['first']))
    assert [row['title'] for row in first.rows] == ['Secret in source code: AWS key']


async def test_an_unknown_ref_is_refused(repo: dict) -> None:
    with pytest.raises(InvalidValueError, match='not a branch, tag or commit'):
        await clone_and_archive(repo['uri'], 'does-not-exist')


async def test_an_unreachable_repository_is_refused(tmp_path) -> None:
    with pytest.raises(InvalidValueError):
        await clone_and_archive((tmp_path / 'nothing-here').as_uri(), 'main')


def test_only_https_is_fetched() -> None:
    assert checked_url('https://example.com/x.git') == 'https://example.com/x.git'

    for bad in ('file:///etc/passwd', 'ext::sh -c id', 'ssh://git@example.com/x', 'http://example.com/x.git', 'git@github.com:x/y.git', ''):
        with pytest.raises(InvalidValueError):
            checked_url(bad)


async def test_fetch_archive_never_reaches_a_non_https_url(repo: dict) -> None:
    """
    `fetch_archive` is the gated entry point `CodeSourceService` calls;
    a non-HTTPS URL must be refused before any clone is attempted.
    """

    with pytest.raises(InvalidValueError):
        await fetch_archive(repo['uri'], 'main')
