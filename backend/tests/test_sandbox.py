"""
The agent's sandbox: what may reach which host, decided before Docker is
touched. The tools are called over MCP with the containers replaced.
"""

import asyncio

import pytest

from fastapi.testclient import TestClient

from app.config import Settings
from app.core.exceptions import InvalidValueError
from app.core.sandbox_tools import WORDLIST, command_line
from app.runtime.sandbox import FILES_CONTAINER, TOOLS_CONTAINER, ExecResult, SandboxRuntime
from tests.test_engagement import engagement_url
from tests.test_mcp import tool, tool_error


class FakeRuntime:
    """
    Keeps what it was asked to run.
    """

    def __init__(self, settings: Settings):
        self.settings = settings
        self.lines, self.shell, self.files = [], [], {}
        self.watch = None

    async def run_tool(self, tool, argv, timeout, watch=None):
        self.lines.append(argv)
        self.watch = watch

        return ExecResult(0, 'x' * 70_000, ''), True

    async def run_shell(self, command, timeout):
        self.shell.append((command, timeout))

        return ExecResult(0, 'done', '')

    async def save(self, name, text):
        self.files[name] = text

    async def stop(self):
        pass


@pytest.fixture
def sandbox(client: TestClient) -> FakeRuntime:
    """
    The scope is on for `*.lab.test` and the lab on this machine.
    """

    scope(client, ['*.lab.test', '10.0.0.0/8', '127.0.0.1'], ['secret.lab.test', '*.lab.test:22'])
    client.app.state.container.sandbox = FakeRuntime(client.app.state.container.settings)

    return client.app.state.container.sandbox


def scope(client: TestClient, include: list, exclude: list, enabled: bool = True) -> None:
    response = client.patch('/api/v1/workspace', json={'scope_enabled': enabled, 'scope_rules': {'in': include, 'out': exclude}})

    assert response.status_code == 200, response.text


def test_a_tool_runs_against_a_target_in_scope(client: TestClient, sandbox: FakeRuntime) -> None:
    result = tool(client, 'sandbox_tool', tool='dirb', target='app.lab.test:8080')

    assert sandbox.lines == [['dirb', 'http://app.lab.test:8080/', WORDLIST, '-S']]
    assert result['installed'] and result['truncated'] and len(result['stdout']) == 60_000
    assert len(sandbox.files[result['saved_as']]) == 70_000


@pytest.mark.parametrize('target', ['evil.com', 'http://evil.com/', 'evil.com:80', 'secret.lab.test', '8.8.8.8', 'http://evil.com#.lab.test/', 'app.lab.test:22'])
def test_a_target_out_of_scope_is_refused(client: TestClient, sandbox: FakeRuntime, target: str) -> None:
    assert tool_error(client, 'sandbox_tool', tool='nmap', target=target)['code'] == 'out_of_scope'
    assert sandbox.lines == []


@pytest.mark.parametrize('target', ['a.lab.test evil.com', '10.0.0.1-5', '10.0.0.0/24', '-iL', 'a.lab.test,evil.com', 'http://a.lab.test@evil.com/', 'http://a.lab.test\\@evil.com/', 'file:///etc/passwd', '127.1'])
def test_only_one_plain_target_is_accepted(client: TestClient, sandbox: FakeRuntime, target: str) -> None:
    assert tool_error(client, 'sandbox_tool', tool='nmap', target=target)['code'] == 'invalid_value'
    assert sandbox.lines == []


@pytest.mark.parametrize('name, args', [
    ('nmap', 'evil.com'), ('nmap', '-iL /workspace/hosts'), ('nmap', '--script http-virustotal'), ('nmap', '--script /workspace/x.nse'), ('nmap', '--proxies http://evil.com'),
    ('nmap', '-sV; curl evil.com'), ('nmap', '-sV $(id)'), ('dirb', '/etc/passwd'), ('dirb', 'common.txt evil.com'), ('dirb', '-p evil.com:80'), ('gobuster', 'dns -d evil.com'),
    ('gobuster', 'dir -r'), ('gobuster', '-w ../etc/shadow'), ('sqlmap', '--os-shell'), ('sqlmap', '--eval=1'), ('sqlmap', '--proxy=http://evil.com'), ('curl', '-L'),
    ('curl', '-x evil.com'), ('curl', '-K /workspace/c'), ('curl', '-d @/etc/passwd'), ('wget', '-i /workspace/l'), ('wafw00f', '-i /workspace/l'), ('nikto', '-useproxy x'),
])
def test_options_that_reach_elsewhere_are_refused(name: str, args: str) -> None:
    with pytest.raises(InvalidValueError):
        command_line(name, args, 'http://app.lab.test/')


def test_options_are_passed_as_arguments() -> None:
    assert command_line('nmap', '-sV -p 80,443 --script http-title', 'app.lab.test') == ['nmap', '-sV', '-p80,443', '--script=http-title', 'app.lab.test']
    assert command_line('gobuster', '-x php -w words.txt', 'http://a/')[-4:] == ['-w', '/workspace/words.txt', '-u', 'http://a/']
    assert command_line('curl', "-H 'X-Test: a; id'", 'http://a/')[1:3] == ['-H', 'X-Test: a; id']

    with pytest.raises(InvalidValueError):
        command_line('nmap', '-p1-65535', 'app.lab.test', 8080)


def test_an_unknown_short_option_is_named_not_the_token_after_it() -> None:
    # gobuster has no -to; it must be reported as the culprit and the user
    # pointed at --timeout, not mis-read as -t 'o' leaving '10s' to be blamed.
    with pytest.raises(InvalidValueError) as caught:
        command_line('gobuster', 'dir -w words.txt -t 20 -to 10s', 'http://a/')

    assert "'-to'" in str(caught.value) and '--timeout' in str(caught.value)
    assert '10s' not in str(caught.value)

    # A real glued thread count still works; a non-numeric one is refused.
    line = command_line('gobuster', '-t20 -w words.txt', 'http://a/')
    assert line[line.index('-t'):line.index('-t') + 2] == ['-t', '20']

    with pytest.raises(InvalidValueError):
        command_line('gobuster', '-t x -w words.txt', 'http://a/')


def test_port_and_path_rules_hold(client: TestClient, sandbox: FakeRuntime) -> None:
    assert tool_error(client, 'sandbox_tool', tool='nmap', target='app.lab.test')['code'] == 'out_of_scope'

    tool(client, 'sandbox_tool', tool='nmap', target='app.lab.test:443')
    assert sandbox.lines.pop() == ['nmap', '-p443', 'app.lab.test']

    scope(client, ['app.lab.test'], [])
    client.post('/api/v1/scope/entries', json={'value': 'http://app.lab.test/admin', 'effect': 'exclude'}).raise_for_status()
    assert tool_error(client, 'sandbox_tool', tool='dirb', target='app.lab.test')['code'] == 'out_of_scope'
    assert tool_error(client, 'sandbox_tool', tool='curl', target='http://app.lab.test/admin')['code'] == 'out_of_scope'
    tool(client, 'sandbox_tool', tool='curl', target='http://app.lab.test/')


def test_this_machine_needs_a_port_that_is_not_phantoms(client: TestClient, sandbox: FakeRuntime) -> None:
    settings = client.app.state.container.settings

    assert tool_error(client, 'sandbox_tool', tool='nmap', target='127.0.0.1')['code'] in ('invalid_value', 'out_of_scope')

    for port in (settings.API_PORT, settings.PROXY_PORT, 5173):
        assert tool_error(client, 'sandbox_tool', tool='curl', target=f'127.0.0.1:{port}')['details']['reason'] == 'own_port'

    tool(client, 'sandbox_tool', tool='nmap', target='http://127.0.0.1:8081/login.php')
    assert sandbox.lines == [['nmap', '-p8081', 'host.docker.internal']]


def test_with_the_scope_off_only_the_targets_are_reached(client: TestClient, sandbox: FakeRuntime) -> None:
    scope(client, [], [], enabled=False)
    assert tool_error(client, 'sandbox_tool', tool='nmap', target='scanme.lab.test')['code'] == 'out_of_scope'

    client.post('/api/v1/targets', json={'identifier': 'lab.test'}).raise_for_status()
    tool(client, 'sandbox_tool', tool='nmap', target='scanme.lab.test')


def test_the_emergency_stop_refuses_and_ends_a_run(client: TestClient, sandbox: FakeRuntime) -> None:
    tool(client, 'sandbox_tool', tool='curl', target='http://app.lab.test/')
    assert sandbox.watch() is None

    client.post('/api/v1/system/halt', json={}).raise_for_status()

    assert 'emergency stop' in sandbox.watch()
    assert tool_error(client, 'sandbox_tool', tool='curl', target='http://app.lab.test/')['code'] != 'out_of_scope'
    assert len(sandbox.lines) == 1


def test_the_user_approves_an_agents_run(client: TestClient, sandbox: FakeRuntime) -> None:
    client.put('/api/v1/agent-approvals/mode', json={'mode': 'ask'}).raise_for_status()

    assert tool_error(client, 'sandbox_tool', tool='curl', target='http://app.lab.test/')['code'] == 'approval_required'
    assert sandbox.lines == []


def test_a_daily_budget_leaves_only_single_requests(client: TestClient, sandbox: FakeRuntime) -> None:
    client.put(engagement_url(), json={'daily_budget': 100}).raise_for_status()

    assert tool_error(client, 'sandbox_tool', tool='dirb', target='http://app.lab.test/')['code'] == 'engagement_refused'
    tool(client, 'sandbox_tool', tool='curl', target='http://app.lab.test/')


def test_shell_commands_get_no_network_and_tools_no_writes(client: TestClient, sandbox: FakeRuntime) -> None:
    tool(client, 'sandbox_run', command='sort runs/a.txt', timeout=7200)
    assert sandbox.shell == [('sort runs/a.txt', sandbox.settings.SANDBOX_MAX_TIMEOUT)]

    runtime = SandboxRuntime(sandbox.settings)
    files, tools = runtime._options(FILES_CONTAINER), runtime._options(TOOLS_CONTAINER)

    assert files['network_mode'] == 'none' and files['cap_add'] == []
    assert [next(iter(item['volumes'].values()))['mode'] for item in (files, tools)] == ['rw', 'ro']
    assert all(list(item['volumes']) == ['phantom-sandbox-workspace'] and item['cap_drop'] == ['ALL'] for item in (files, tools))


def test_a_stopped_run_kills_the_container(settings: Settings) -> None:
    runtime = SandboxRuntime(settings)
    killed, loop = asyncio.Event(), None

    class Container:
        def kill(self):
            loop.call_soon_threadsafe(killed.set)

    async def scenario() -> ExecResult:
        nonlocal loop
        loop = asyncio.get_running_loop()
        runtime._container = lambda name: Container()
        runtime._exec = lambda *args: asyncio.run_coroutine_threadsafe(killed.wait(), loop).result() and ExecResult(137, 'part', '')
        result = await runtime._run(TOOLS_CONTAINER, ['nmap'], 60, '/', lambda: 'The emergency stop is on')
        await runtime.stop()

        return result

    result = asyncio.run(scenario())

    assert (result.stopped, result.stdout) == ('The emergency stop is on', 'part')
