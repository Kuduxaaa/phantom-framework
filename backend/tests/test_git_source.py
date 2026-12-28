"""
Fetching one ref of a Git repository as a zip (`git_source.py`): a real,
local, offline repository proves the clone and archive mechanics; the
transport gate and the SSH mechanics (host-key pinning, the key file,
the command built for `ssh`) are each proven separately, with no
network and no repository needed for most of them.
"""

import subprocess

import pytest

from app.core.exceptions import InvalidValueError
from app.core.findings.formats.git_source import (
    checked_url, clone_and_archive, fetch_archive, fingerprint, is_ssh_shaped, scan_host_key, ssh_endpoint, ssh_env, transport,
)
from app.core.findings.formats.source import read_source


ED25519_LINE = 'example.com ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl'

RSA_LINE = 'example.com ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQDExample=='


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
    head, new_key, head_commit = await clone_and_archive(repo['uri'], 'main')
    assert read_source(head).rows == [] and new_key is None

    tagged, _, tagged_commit = await clone_and_archive(repo['uri'], 'v1')
    assert read_source(tagged).rows == []
    assert tagged_commit == head_commit, 'the tag points at the same commit main is on'

    first, _, first_commit = await clone_and_archive(repo['uri'], repo['first'])
    assert [row['title'] for row in read_source(first).rows] == ['Secret in source code: AWS key']
    assert first_commit == repo['first']


async def test_the_resolved_commit_is_cited_in_a_finding_read_from_it(repo: dict) -> None:
    data, _, commit = await clone_and_archive(repo['uri'], repo['first'])
    row = read_source(data, commit).rows[0]

    assert row['commit'] == commit
    assert f'at commit `{commit}`' in row['description']


async def test_an_unknown_ref_is_refused(repo: dict) -> None:
    with pytest.raises(InvalidValueError, match='not a branch, tag or commit'):
        await clone_and_archive(repo['uri'], 'does-not-exist')


async def test_an_unreachable_repository_is_refused(tmp_path) -> None:
    with pytest.raises(InvalidValueError):
        await clone_and_archive((tmp_path / 'nothing-here').as_uri(), 'main')


def test_https_and_ssh_are_fetched() -> None:
    assert checked_url('https://example.com/x.git') == 'https://example.com/x.git'
    assert checked_url('ssh://git@example.com/x.git') == 'ssh://git@example.com/x.git'
    assert checked_url('git@example.com:owner/x.git') == 'git@example.com:owner/x.git'
    assert checked_url('example.com:owner/x.git') == 'example.com:owner/x.git'

    bad = (
        'file:///etc/passwd', 'ext::sh -c id', 'fd::2,3', 'http://example.com/x.git', '',
        '/etc/passwd', 'relative/path', 'C:/local/path', 'C:\\local\\path', 'a:b',
    )

    for value in bad:
        with pytest.raises(InvalidValueError):
            checked_url(value)


def test_is_ssh_shaped_agrees_with_transport_but_never_matches_a_test_fixtures_uri() -> None:
    for ssh_url in ('ssh://git@example.com/x.git', 'git@example.com:owner/x.git', 'example.com:owner/x.git'):
        assert is_ssh_shaped(ssh_url)
        assert transport(ssh_url) == 'ssh'

    assert not is_ssh_shaped('https://example.com/x.git')
    assert not is_ssh_shaped('file:///home/user/repo.git')
    assert not is_ssh_shaped('/home/user/repo.git')


def test_ssh_endpoint_reads_the_host_and_port() -> None:
    assert ssh_endpoint('ssh://git@example.com/x.git') == ('example.com', 22)
    assert ssh_endpoint('ssh://git@example.com:2222/x.git') == ('example.com', 2222)
    assert ssh_endpoint('git@example.com:owner/x.git') == ('example.com', 22)
    assert ssh_endpoint('example.com:owner/x.git') == ('example.com', 22)


def test_fingerprint_matches_the_known_openssh_format() -> None:
    assert fingerprint(ED25519_LINE) == 'SHA256:+DiY3wvvV6TuJJhbpZisF/zLDA0zPMSvHdkr4UvCOqU'

    # Different key material makes a different fingerprint.
    assert fingerprint(RSA_LINE) != fingerprint(ED25519_LINE)


async def test_fetch_archive_never_reaches_a_non_https_non_ssh_url(repo: dict) -> None:
    """
    `fetch_archive` is the gated entry point `CodeSourceService` calls;
    a URL `transport` refuses must be refused before any clone is
    attempted.
    """

    with pytest.raises(InvalidValueError):
        await fetch_archive(repo['uri'], 'main')


async def test_scan_host_key_prefers_ed25519_over_other_types(monkeypatch: pytest.MonkeyPatch) -> None:
    def fake_run(args, **kwargs):
        assert args[0] == 'ssh-keyscan' and '-p' in args and '22' in args and args[-1] == 'example.com'

        return subprocess.CompletedProcess(args, 0, stdout=f'# comment\n{RSA_LINE}\n{ED25519_LINE}\n'.encode(), stderr=b'')

    monkeypatch.setattr(subprocess, 'run', fake_run)

    assert await scan_host_key('example.com', 22) == ED25519_LINE


async def test_scan_host_key_refused_when_the_host_is_unreachable(monkeypatch: pytest.MonkeyPatch) -> None:
    def fake_run(args, **kwargs):
        raise subprocess.TimeoutExpired(args, kwargs.get('timeout', 0))

    monkeypatch.setattr(subprocess, 'run', fake_run)

    with pytest.raises(InvalidValueError, match='example.com'):
        await scan_host_key('example.com', 22)


async def test_scan_host_key_refused_when_no_recognised_key_type_is_offered(monkeypatch: pytest.MonkeyPatch) -> None:
    def fake_run(args, **kwargs):
        return subprocess.CompletedProcess(args, 0, stdout=b'example.com ssh-weird AAAA==\n', stderr=b'')

    monkeypatch.setattr(subprocess, 'run', fake_run)

    with pytest.raises(InvalidValueError, match='did not offer'):
        await scan_host_key('example.com', 22)


async def test_ssh_env_pins_a_fetched_key_and_verifies_a_given_one(monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    def fake_run(args, **kwargs):
        return subprocess.CompletedProcess(args, 0, stdout=f'{ED25519_LINE}\n'.encode(), stderr=b'')

    monkeypatch.setattr(subprocess, 'run', fake_run)

    fetched, new_key = await ssh_env(str(tmp_path), 'git@example.com:owner/x.git', 'the-private-key', None)
    assert new_key == ED25519_LINE

    command = fetched['GIT_SSH_COMMAND']
    assert 'StrictHostKeyChecking=yes' in command and 'BatchMode=yes' in command and 'IdentitiesOnly=yes' in command
    assert '-p 22' in command and '-i' in command

    verified, no_new_key = await ssh_env(str(tmp_path), 'git@example.com:owner/x.git', None, ED25519_LINE)
    assert no_new_key is None and '-i' not in verified['GIT_SSH_COMMAND']
