"""
The file tools of the agent's sandbox, called over MCP. The commands they
build run for real, in a folder that stands for the workspace.
"""

import shlex
import shutil
import subprocess

from pathlib import Path

import pytest

from fastapi.testclient import TestClient

from app.core.workspace_files import file_pattern
from app.runtime.sandbox import ExecResult, SandboxRuntime
from tests.test_mcp import tool, tool_error


SHELL = shutil.which('sh')

pytestmark = pytest.mark.skipif(SHELL is None, reason='needs a POSIX shell')


class FolderRuntime(SandboxRuntime):
    """
    Runs what the files container would run, in a folder.
    """

    def __init__(self, settings, folder: Path):
        super().__init__(settings)
        self.folder = folder

    async def _run(self, name, argv, timeout, workdir, watch=None):
        place = self.folder.as_posix()
        line = [part.replace('/workspace', place, 1) if part.startswith('/workspace') else part for part in argv]
        done = subprocess.run([SHELL], input=shlex.join(line).encode('utf-8'), cwd=self.folder, capture_output=True, timeout=60)

        return ExecResult(done.returncode, done.stdout.decode('utf-8', 'replace').replace(place, '/workspace'), done.stderr.decode('utf-8', 'replace'))

    def _put(self, name, text):
        target = self.folder / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(text.encode('utf-8'))

    async def stop(self):
        pass


@pytest.fixture
def folder(client: TestClient, tmp_path: Path) -> Path:
    place = tmp_path / 'files'
    place.mkdir()
    client.app.state.container.sandbox = FolderRuntime(client.app.state.container.settings, place)

    return place


def test_a_file_is_written_read_and_edited(client: TestClient, folder: Path) -> None:
    assert tool(client, 'sandbox_write', path='lists/a b.txt', content='one\ntwo\ntwo\n') == {'path': 'lists/a b.txt', 'size': 12, 'replaced': False}
    assert tool(client, 'sandbox_read', path='/workspace/lists/a b.txt', offset=2, limit=1) == {'path': 'lists/a b.txt', 'offset': 2, 'lines': 3, 'content': 'two', 'truncated': True}
    assert 'copy the passage' in tool_error(client, 'sandbox_edit', path='lists/a b.txt', old_text='three', new_text='x')['message']
    assert '2 times' in tool_error(client, 'sandbox_edit', path='lists/a b.txt', old_text='two', new_text='x')['message']
    assert tool(client, 'sandbox_edit', path='lists/a b.txt', old_text='two', new_text='$(id)', replace_all=True)['replacements'] == 2
    assert (folder / 'lists' / 'a b.txt').read_bytes() == b'one\n$(id)\n$(id)\n'
    assert tool(client, 'sandbox_write', path='lists/a b.txt', content='')['replaced']


def test_files_are_found_and_searched(client: TestClient, folder: Path) -> None:
    for name in ('hosts.txt', 'runs/nmap.txt', 'runs/deep/x.js'):
        tool(client, 'sandbox_write', path=name, content=f'Port 80 in {name}\nnothing\n')

    assert {row['path'] for row in tool(client, 'sandbox_glob', pattern='*.{txt,js}')['files']} == {'hosts.txt', 'runs/nmap.txt', 'runs/deep/x.js'}
    assert [row['path'] for row in tool(client, 'sandbox_glob', pattern='*.txt', path='runs')['files']] == ['runs/nmap.txt']
    assert tool(client, 'sandbox_grep', pattern='^port [0-9]+', ignore_case=True, include='*.js')['matches'] == ['runs/deep/x.js:1:Port 80 in runs/deep/x.js']
    assert tool(client, 'sandbox_grep', pattern='absent') == {'matches': [], 'truncated': False}
    assert tool(client, 'sandbox_grep', pattern='Port', limit=2)['truncated']
    assert tool_error(client, 'sandbox_grep', pattern='(')['code'] == 'invalid_value'


@pytest.mark.parametrize('path', ['../etc/passwd', '/etc/passwd', '/workspace/../etc/passwd', '/workspace2/x'])
def test_paths_stay_in_the_workspace(client: TestClient, folder: Path, path: str) -> None:
    assert 'outside' in tool_error(client, 'sandbox_read', path=path)['message']
    assert 'outside' in tool_error(client, 'sandbox_write', path=path, content='x')['message']
    assert 'outside' in tool_error(client, 'sandbox_grep', path=path, pattern='x')['message']


def test_what_is_not_a_text_file_is_named(client: TestClient, folder: Path) -> None:
    (folder / 'image').write_bytes(b'\x89PNG\x00\xff\n')
    (folder / 'runs').mkdir()

    assert 'not a UTF-8' in tool_error(client, 'sandbox_edit', path='image', old_text='PNG', new_text='x')['message']
    assert 'is a folder' in tool_error(client, 'sandbox_read', path='runs')['message']
    assert 'is a folder' in tool_error(client, 'sandbox_write', path='runs', content='x')['message']
    assert 'not in the workspace' in tool_error(client, 'sandbox_read', path='gone')['message']


@pytest.mark.parametrize('pattern, path, found', [
    ('*.txt', 'a/b.txt', True), ('a/*.txt', 'a/b/c.txt', False), ('a/**/*.txt', 'a/c.txt', True), ('a/**', 'a/b/c', True), ('?.js', 'ab.js', False), ('x.t', 'xat', False), ('a,b', 'a,b', True),
])
def test_patterns(pattern: str, path: str, found: bool) -> None:
    assert bool(file_pattern(pattern).fullmatch(path)) is found
