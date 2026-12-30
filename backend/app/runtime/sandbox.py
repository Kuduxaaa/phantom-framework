"""
The containers of the agent's sandbox (`docs/guides/agent-sandbox.md`).

There are two, made from the same image and kept between commands. The
tools container has a network and runs only the command lines
`app.core.sandbox_tools` builds; it sees the workspace read-only. The
files container has the workspace to write to and no network at all, and
runs the agent's own shell commands. Neither gets a folder of the host, the
Docker socket or any setting of Phantom.

Nothing is decided here: `SandboxService` checks the scope and the
engagement rules first. The Docker SDK is imported on first use, so
Phantom runs without Docker.
"""

import asyncio
import hashlib
import io
import json
import tarfile
import time

from dataclasses import dataclass
from typing import Any, Callable, Dict, List, Optional, Sequence

from app.config import Settings
from app.core.exceptions import ServiceUnavailableError
from app.core.sandbox_tools import WORKDIR, SandboxTool
from app.utils.logger import logger


TOOLS_CONTAINER = 'phantom-sandbox-tools'

FILES_CONTAINER = 'phantom-sandbox-files'

NETWORK = 'phantom-sandbox'

VOLUME = 'phantom-sandbox-workspace'

HOST_NAME = 'host.docker.internal'

SHOWN = 60_000

KEPT = 5_000_000

EDITED = 2_000_000
"""
Largest file the agent may edit in place, in bytes.
"""

IS_FOLDER, IS_MISSING, IS_LARGE = 21, 22, 23
"""
Exit codes of `EXISTING` for a path that cannot be read as one file.
"""

EXISTING = f'[ -d "$1" ] && exit {IS_FOLDER}; [ -f "$1" ] || exit {IS_MISSING};'

INSTALL_SECONDS = 600

GRACE_SECONDS = 5

CAPABILITIES = ('CHOWN', 'DAC_OVERRIDE', 'FOWNER', 'SETGID', 'SETUID', 'NET_RAW')
"""
What apt and raw-socket scans need; every other one is dropped.
"""

PREPARE = (
    'echo "precedence ::ffff:0:0/96 100" > /etc/gai.conf;'
    f' hosts=$(grep -v ":.*{HOST_NAME}" /etc/hosts) && echo "$hosts" > /etc/hosts;'
    ' exec sleep infinity'
)
"""
Names resolve to IPv4 first, and the host to IPv4 alone: the container
network has no IPv6 route, and some tools try only the first address.
"""

Watch = Callable[[], Optional[str]]


@dataclass(frozen=True)
class ExecResult:
    """
    The outcome of one command.

    Attributes:
        exit_code: Exit status.
        stdout: Standard output, at most `KEPT` bytes.
        stderr: Standard error, the same.
        timed_out: The time limit ended it.
        duration_ms: How long it ran.
        stopped: Why Phantom ended it early, such as the emergency stop.
    """

    exit_code:   int
    stdout:      str
    stderr:      str
    timed_out:   bool = False
    duration_ms: int = 0
    stopped:     Optional[str] = None


class SandboxRuntime:
    """
    Starts, uses and stops the containers. Each runs one command at a
    time, so ending a command never ends another one.
    """

    def __init__(self, settings: Settings):
        self.settings = settings
        self._client: Any = None
        self._locks: Dict[str, asyncio.Lock] = {name: asyncio.Lock() for name in (TOOLS_CONTAINER, FILES_CONTAINER)}
        self._idle: Dict[str, asyncio.Task] = {}

    def _connect(self) -> Any:
        """
        The Docker client.

        Raises:
            ServiceUnavailableError: The sandbox is off, or Docker is not
                there.
        """

        if not self.settings.SANDBOX_ENABLED:
            raise ServiceUnavailableError('The sandbox is turned off (PHANTOM_SANDBOX_ENABLED)')

        if self._client is None:
            try:
                import docker

            except ImportError as error:
                raise ServiceUnavailableError('The sandbox needs the docker Python package: pip install -r backend/requirements.txt') from error

            try:
                host = self.settings.SANDBOX_DOCKER_HOST
                options = {'timeout': int(self.settings.SANDBOX_MAX_TIMEOUT) + 60}
                client = docker.DockerClient(base_url=host, **options) if host else docker.from_env(**options)
                client.ping()

            except Exception as error:
                raise ServiceUnavailableError('The sandbox cannot reach Docker. Start Docker, or see docs/guides/agent-sandbox.md') from error

            self._client = client

        return self._client

    def _options(self, name: str) -> Dict[str, Any]:
        """
        How a container is created.
        """

        tools = name == TOOLS_CONTAINER

        return {
            'command':      ['sh', '-c', PREPARE],
            'init':         True,
            'mem_limit':    f'{self.settings.SANDBOX_MEMORY_MB}m',
            'nano_cpus':    int(self.settings.SANDBOX_CPUS * 1_000_000_000),
            'pids_limit':   self.settings.SANDBOX_PIDS,
            'cap_drop':     ['ALL'],
            'cap_add':      list(CAPABILITIES) if tools else [],
            'security_opt': ['no-new-privileges'],
            'volumes':      {VOLUME: {'bind': WORKDIR, 'mode': 'ro' if tools else 'rw'}},
            **({'network': NETWORK, 'extra_hosts': {HOST_NAME: 'host-gateway'}} if tools else {'network_mode': 'none'}),
        }

    def _container(self, name: str) -> Any:
        """
        The running container, made again when its settings changed.
        """

        client = self._connect()

        from docker.errors import DockerException, NotFound

        options = self._options(name)
        spec = hashlib.sha256(json.dumps([self.settings.SANDBOX_IMAGE, options], sort_keys=True).encode()).hexdigest()[:16]

        try:
            try:
                container = client.containers.get(name)

                if container.labels.get('phantom.sandbox') != spec:
                    container.remove(force=True)
                    container = None

            except NotFound:
                container = None

            if container is None:
                if name == TOOLS_CONTAINER and not client.networks.list(names=[f'^{NETWORK}$']):
                    client.networks.create(NETWORK, driver='bridge')

                logger.info('Creating the sandbox container %s from %s', name, self.settings.SANDBOX_IMAGE)
                container = client.containers.run(self.settings.SANDBOX_IMAGE, name=name, detach=True, labels={'phantom.sandbox': spec}, **options)

            elif container.status != 'running':
                container.start()

            return container

        except DockerException as error:
            raise ServiceUnavailableError(f'The sandbox container could not be started: {error}'[:500]) from error

    def _exec(self, container: Any, argv: Sequence[str], timeout: float, workdir: str) -> ExecResult:
        """
        Run an argument list and collect what it prints.
        """

        from docker.errors import DockerException

        api = container.client.api
        started = time.monotonic()
        parts: List[List[bytes]] = [[], []]
        sizes = [0, 0]

        try:
            created = api.exec_create(
                container.id, ['timeout', f'--kill-after={GRACE_SECONDS}', str(max(1, int(timeout))), *argv],
                workdir=workdir, environment={'DEBIAN_FRONTEND': 'noninteractive', 'TERM': 'dumb'},
            )['Id']

            for pair in api.exec_start(created, stream=True, demux=True):
                for index, chunk in enumerate(pair):
                    if chunk and sizes[index] < KEPT:
                        parts[index].append(chunk[:KEPT - sizes[index]])
                        sizes[index] += len(chunk)

            code = api.exec_inspect(created)['ExitCode']

        except DockerException as error:
            raise ServiceUnavailableError(f'The sandbox command failed to run: {error}'[:500]) from error

        elapsed = time.monotonic() - started
        out, err = (b''.join(part).decode('utf-8', 'replace') for part in parts)

        return ExecResult(-1 if code is None else code, out, err, code in (124, 137) and elapsed >= int(timeout) - 1, int(elapsed * 1000))

    async def _run(self, name: str, argv: Sequence[str], timeout: float, workdir: str, watch: Optional[Watch] = None) -> ExecResult:
        """
        Run in a container; the caller holds its lock. `watch` is asked
        every second and ends the command when it gives a reason.
        """

        container = await asyncio.to_thread(self._container, name)
        work = asyncio.ensure_future(asyncio.to_thread(self._exec, container, argv, timeout, workdir))
        reason = None

        try:
            while not (await asyncio.wait({work}, timeout=1.0))[0]:
                reason = watch() if watch is not None else None

                if reason is not None:
                    await asyncio.to_thread(container.kill)
                    break

            result = await asyncio.shield(work)

        except asyncio.CancelledError:
            work.add_done_callback(lambda done: done.cancelled() or done.exception())
            await asyncio.shield(asyncio.to_thread(self._halt, name))
            raise

        except ServiceUnavailableError:
            if reason is None:
                raise

            result = ExecResult(137, '', '')

        self._rest(name)

        return result if reason is None else ExecResult(result.exit_code, result.stdout, result.stderr, False, result.duration_ms, reason)

    def _rest(self, name: str) -> None:
        """
        Stop a container once it has been idle long enough. What is
        installed in it stays.
        """

        async def later() -> None:
            await asyncio.sleep(self.settings.SANDBOX_IDLE_SECONDS)

            async with self._locks[name]:
                await asyncio.to_thread(self._halt, name)

        if name in self._idle:
            self._idle[name].cancel()

        self._idle[name] = asyncio.get_running_loop().create_task(later())

    def _halt(self, name: str, remove: bool = False) -> None:
        if self._client is None:
            return

        from docker.errors import DockerException

        try:
            container = self._client.containers.get(name)

            if remove:
                container.remove(force=True)

            elif container.status == 'running':
                container.kill()

        except DockerException:
            pass

    async def run_tool(self, tool: SandboxTool, argv: Sequence[str], timeout: float, watch: Optional[Watch] = None) -> tuple[ExecResult, bool]:
        """
        Run a tool, installing it first when it is missing.

        Returns:
            The result, and whether the tool was installed now.
        """

        async with self._locks[TOOLS_CONTAINER]:
            installed = False
            present = await self._run(TOOLS_CONTAINER, ['sh', '-c', 'command -v "$1" && dpkg -s $2 >/dev/null', 'sh', tool.binary, ' '.join(tool.packages)], 20, '/')

            if present.exit_code != 0:
                line = f'apt-get update -qq && apt-get install -y -qq --no-install-recommends {" ".join(tool.packages)}' + (f' && {tool.setup}' if tool.setup else '')
                done = await self._run(TOOLS_CONTAINER, ['sh', '-c', line], INSTALL_SECONDS, '/', watch)

                if done.stopped:
                    return done, False

                if done.exit_code != 0:
                    raise ServiceUnavailableError(f'{tool.binary} could not be installed in the sandbox', details={'output': (done.stderr or done.stdout)[-2000:]})

                installed = True

            return await self._run(TOOLS_CONTAINER, argv, timeout, '/', watch), installed

    async def run_shell(self, command: str, timeout: float) -> ExecResult:
        """
        Run a shell command in the files container, which has no network.
        """

        async with self._locks[FILES_CONTAINER]:
            return await self._run(FILES_CONTAINER, ['sh', '-c', command], timeout, WORKDIR)

    async def run_files(self, argv: Sequence[str], timeout: float) -> ExecResult:
        """
        Run an argument list, not shell text, in the files container.
        """

        async with self._locks[FILES_CONTAINER]:
            return await self._run(FILES_CONTAINER, argv, timeout, WORKDIR)

    def _put(self, name: str, text: str) -> None:
        data = text.encode('utf-8')
        packed = io.BytesIO()

        with tarfile.open(fileobj=packed, mode='w') as archive:
            entry = tarfile.TarInfo(name)
            entry.size, entry.mtime = len(data), int(time.time())
            archive.addfile(entry, io.BytesIO(data))

        self._container(FILES_CONTAINER).put_archive(WORKDIR, packed.getvalue())

    async def save(self, name: str, text: str) -> None:
        """
        Put a text file into the workspace.
        """

        async with self._locks[FILES_CONTAINER]:
            await asyncio.to_thread(self._put, name, text)
            self._rest(FILES_CONTAINER)

    async def rewrite(self, name: str, change: Callable[[ExecResult], str]) -> None:
        """
        Replace a workspace file with what `change` makes of it. Nothing
        else runs in between, so no other change is lost.

        Args:
            name: Its path from the workspace.
            change: Gets the file as it is, or an exit code of `EXISTING`,
                and returns the new text, or raises to leave it alone.
        """

        script = f'{EXISTING} [ "$(wc -c < "$1")" -le {EDITED} ] || exit {IS_LARGE}; cat -- "$1"'

        async with self._locks[FILES_CONTAINER]:
            text = change(await self._run(FILES_CONTAINER, ['sh', '-c', script, 'sh', f'{WORKDIR}/{name}'], 30, WORKDIR))
            await asyncio.to_thread(self._put, name, text)

    async def reset(self) -> None:
        """
        Remove both containers with what is installed in them. The
        workspace files stay.
        """

        await asyncio.to_thread(self._connect)

        for name, lock in self._locks.items():
            async with lock:
                await asyncio.to_thread(self._halt, name, True)

    async def stop(self) -> None:
        """
        Stop the containers with Phantom.
        """

        for task in self._idle.values():
            task.cancel()

        self._idle.clear()

        for name in self._locks:
            await asyncio.to_thread(self._halt, name)
