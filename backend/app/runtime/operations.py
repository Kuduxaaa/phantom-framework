"""
The operations sandbox of one run (`docs/design/engagement-sandbox.md`).

Every run gets a container and a workspace volume of its own, named after
the run and removed with it, so nothing one run leaves behind is seen by
another. The agent's shared sandbox (`app.runtime.sandbox`) is not touched.

This is the room only. It has no network at all, and nothing runs commands
in it yet: reach into the scope comes with an egress filter of its own. It
is off unless `SANDBOX_OPS_ENABLED` is set.
"""

import asyncio
import hashlib
import platform

from typing import Any, Callable, Dict, List

from app.config import Settings
from app.core.exceptions import InvalidStateError, ServiceUnavailableError
from app.core.sandbox_tools import WORKDIR
from app.runtime.sandbox import SandboxRuntime
from app.utils.logger import logger


OWNER = 'phantom.operations.owner'
"""
Label with the Phantom instance a container or volume belongs to: several may
share one Docker daemon, and none may remove or reuse what is another's.
"""

RUN = 'phantom.operations.run'


def owner_of(settings: Settings) -> str:
    """
    A short name of this Phantom instance that stays the same between starts.

    It must tell apart two instances that share one Docker daemon — including
    two on the same machine that share a files directory but bind different
    addresses (the launcher sets `API_HOST`/`API_PORT`) or use different
    databases — so neither removes or reuses the other's containers, while
    staying the same across a restart so an instance still finds and clears
    what a crash of its own left behind.
    """

    parts = '|'.join((
        platform.node(),
        str(settings.FILES_DIR.resolve()),
        settings.API_HOST,
        str(settings.API_PORT),
        settings.DATABASE_URL,
    ))

    return hashlib.sha256(parts.encode()).hexdigest()[:12]


class OperationsRuntime:
    """
    Opens and removes the sandboxes of runs. One change happens at a time,
    so the limit holds and a removal never meets a half-made sandbox.
    """

    def __init__(self, settings: Settings, sandbox: SandboxRuntime, halted: Callable[[], bool]):
        self.settings = settings
        self.owner = owner_of(settings)
        self._sandbox = sandbox
        self._halted = halted
        self._lock = asyncio.Lock()
        self._clean = False

    def name(self, run: int) -> str:
        """
        The name of a run's container and volume.
        """

        return f'phantom-ops-{self.owner}-{run}'

    def _options(self, run: int) -> Dict[str, Any]:
        """
        How a run's container is created.
        """

        return {
            'command':      ['sleep', 'infinity'],
            'init':         True,
            'labels':       {OWNER: self.owner, RUN: str(run)},
            'mem_limit':    f'{self.settings.SANDBOX_MEMORY_MB}m',
            'nano_cpus':    int(self.settings.SANDBOX_CPUS * 1_000_000_000),
            'pids_limit':   self.settings.SANDBOX_PIDS,
            'cap_drop':     ['ALL'],
            'security_opt': ['no-new-privileges'],
            'network_mode': 'none',
            'volumes':      {self.name(run): {'bind': WORKDIR, 'mode': 'rw'}},
            'working_dir':  WORKDIR,
        }

    def _refuse(self) -> None:
        if not self.settings.SANDBOX_OPS_ENABLED:
            raise ServiceUnavailableError('The operations sandbox is turned off (PHANTOM_SANDBOX_OPS_ENABLED)')

        if self._halted():
            raise InvalidStateError('The emergency stop is on: no operations sandbox is opened until it is lifted')

    def _create(self, run: int) -> str:
        client = self._sandbox._connect()
        name = self.name(run)

        from docker.errors import DockerException

        try:
            held = client.containers.list(all=True, filters={'label': f'{OWNER}={self.owner}'})

            for container in held:
                if container.name == name:
                    if container.status != 'running':
                        container.start()

                    return name

            if len(held) >= self.settings.SANDBOX_OPS_MAX:
                raise InvalidStateError(f'{len(held)} operations sandboxes are open, the most allowed (PHANTOM_SANDBOX_OPS_MAX)')

            logger.info('Creating the operations sandbox %s', name)
            client.volumes.create(name, labels={OWNER: self.owner, RUN: str(run)})
            client.containers.run(self.settings.SANDBOX_IMAGE, name=name, detach=True, **self._options(run))

            return name

        except DockerException as error:
            self._remove(self._labels(run))

            raise ServiceUnavailableError(f'The operations sandbox could not be started: {error}'[:500]) from error

    def _remove(self, labels: List[str]) -> List[str]:
        """
        Remove what carries all the labels, containers before the volumes
        they hold. One that cannot be removed does not keep the others.

        Returns:
            What is still there, with the reason.
        """

        client = self._sandbox._connect()

        from docker.errors import DockerException, NotFound

        left: List[str] = []

        for kind, listed in (
            ('container', lambda: client.containers.list(all=True, filters={'label': labels})),
            ('volume', lambda: client.volumes.list(filters={'label': labels})),
        ):
            try:
                found = listed()

            except DockerException as error:
                left.append(f'{kind}s: {error}')
                continue

            for item in found:
                try:
                    item.remove(force=True)

                except NotFound:
                    continue

                except DockerException as error:
                    left.append(f'{kind} {item.name}: {error}')

        return left

    async def _removed(self, labels: List[str]) -> None:
        left = await asyncio.to_thread(self._remove, labels)

        if left:
            raise ServiceUnavailableError(f'An operations sandbox could not be removed: {"; ".join(left)}'[:500])

    async def open(self, run: int) -> str:
        """
        The sandbox of a run, made when it has none.

        Returns:
            The name of its container.

        Raises:
            InvalidStateError: The emergency stop is on, or as many are
                open as allowed.
            ServiceUnavailableError: It is turned off, or Docker failed.
        """

        self._refuse()

        async with self._lock:
            self._refuse()

            if not self._clean:
                await self._removed([f'{OWNER}={self.owner}'])
                self._clean = True

            work = asyncio.ensure_future(asyncio.to_thread(self._create, run))

            try:
                name = await asyncio.shield(work)

            except asyncio.CancelledError:
                # The thread goes on: wait for it, then take back what it made.
                await asyncio.wait({work})

                if work.exception() is None:
                    await self._removed(self._labels(run))

                raise

            if self._halted():
                await self._removed(self._labels(run))
                self._refuse()

            return name

    def _labels(self, run: int) -> List[str]:
        return [f'{OWNER}={self.owner}', f'{RUN}={run}']

    async def close(self, run: int) -> None:
        """
        Remove a run's container and its workspace. Nothing happens when it
        has none.

        Raises:
            ServiceUnavailableError: Something of it is still there.
        """

        if not self.settings.SANDBOX_OPS_ENABLED:
            return

        async with self._lock:
            await self._removed(self._labels(run))

    async def close_all(self) -> bool:
        """
        Remove every sandbox of this installation: at the emergency stop,
        with Phantom, and at a start for those a crash left. A failure is
        logged, since none of the three may fail on it.

        Returns:
            Whether nothing is left.
        """

        if not self.settings.SANDBOX_OPS_ENABLED:
            return True

        async with self._lock:
            try:
                await self._removed([f'{OWNER}={self.owner}'])

            except ServiceUnavailableError as error:
                logger.error('Operations sandboxes may be left behind: %s', error)
                self._clean = False

                return False

            self._clean = True

            return True
