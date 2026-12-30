"""
Supervised background work (`docs/architecture.md`, "Background work").

A `Supervisor` owns the loops that run for as long as the application
does. Without one, a loop that raises ends for good and nobody learns of
it until its effect is missed: a dated scope entry that never expires, a
retention policy that is never applied. A supervised job that ends is
logged with its name and started again after a delay that grows while it
keeps failing, its state can be read, and stopping is bounded and names
whatever did not stop.

`every` is the loop most jobs are: do the work, survive its failure, wait.
"""

import asyncio
import logging
import time

from dataclasses import dataclass
from typing import Any, Awaitable, Callable, Dict, List, Optional


logger = logging.getLogger(__name__)

FIRST_DELAY = 1.0

LONGEST_DELAY = 300.0

STEADY_SECONDS = 60.0


@dataclass
class Job:
    """
    One supervised loop.

    Attributes:
        name: Stable name, used in logs and diagnostics.
        run: Starts the loop; called again after each unexpected end.
        task: The supervising task, None before the start.
        restarts: How many times the loop ended and was started again.
        waiting: The loop has ended and waits for its next start.
        error: Type of the exception that last ended it, never its text,
            which may quote private data.
    """

    name:     str
    run:      Callable[[], Awaitable[None]]
    task:     Optional['asyncio.Task[None]'] = None
    restarts: int = 0
    waiting:  bool = False
    error:    Optional[str] = None

    @property
    def alive(self) -> bool:
        """
        Whether the loop is running now.
        """

        return self.task is not None and not self.task.done() and not self.waiting


class Supervisor:
    """
    Start, watch, restart and stop a set of named loops.
    """

    def __init__(self, first_delay: float = FIRST_DELAY, longest_delay: float = LONGEST_DELAY, steady_seconds: float = STEADY_SECONDS):
        self.first_delay = first_delay
        self.longest_delay = longest_delay
        self.steady_seconds = steady_seconds
        self._jobs: Dict[str, Job] = {}

    def start(self, name: str, run: Callable[[], Awaitable[None]]) -> None:
        """
        Start a loop and keep it running.

        Args:
            name: Unique name of the job.
            run: Called without arguments for each (re)start.

        Raises:
            ValueError: A job of that name is already running.
        """

        known = self._jobs.get(name)

        if known is not None and known.task is not None and not known.task.done():
            raise ValueError(f'Background job {name} is already running')

        job = Job(name, run)
        job.task = asyncio.get_running_loop().create_task(self._keep(job), name=f'background-{name}')
        self._jobs[name] = job

    async def _keep(self, job: Job) -> None:
        """
        Run a job's loop, again after each unexpected end.
        """

        delay = self.first_delay

        while True:
            started = time.monotonic()

            try:
                await job.run()
                job.error = None
                logger.error('Background job %s ended on its own', job.name)

            except Exception as error:
                job.error = type(error).__name__
                logger.exception('Background job %s failed', job.name)

            if time.monotonic() - started >= self.steady_seconds:
                delay = self.first_delay

            job.waiting = True
            logger.info('Background job %s starts again in %.0f s', job.name, delay)
            await asyncio.sleep(delay)

            job.waiting = False
            job.restarts += 1
            delay = min(delay * 2, self.longest_delay)

    def status(self) -> List[Dict[str, Any]]:
        """
        Every job as `{name, alive, restarts, error}`, by name.
        """

        return [
            {'name': job.name, 'alive': job.alive, 'restarts': job.restarts, 'error': job.error}
            for _, job in sorted(self._jobs.items())
        ]

    async def stop(self, limit: float) -> List[str]:
        """
        Cancel every job and wait for them together.

        Args:
            limit: Most seconds to wait.

        Returns:
            Names of the jobs that had not stopped by then.
        """

        tasks = {job.task: job.name for job in self._jobs.values() if job.task is not None}

        for task in tasks:
            task.cancel()

        if not tasks:
            return []

        done, pending = await asyncio.wait(tasks, timeout=limit)

        for task in done:
            if not task.cancelled() and task.exception() is not None:
                logger.warning('Background job %s failed while stopping', tasks[task], exc_info=task.exception())

        late = sorted(tasks[task] for task in pending)

        if late:
            logger.warning('Background jobs did not stop within %s s: %s', limit, ', '.join(late))

        return late


async def every(seconds: float, work: Callable[[], Awaitable[Any]], failure: str, at_once: bool = False) -> None:
    """
    Do some work on an interval until cancelled; a failure is logged and
    the next turn comes as usual.

    Args:
        seconds: Wait between the end of one turn and the next.
        work: The work of one turn.
        failure: Log message for a turn that raised.
        at_once: Do the first turn before the first wait.
    """

    if not at_once:
        await asyncio.sleep(seconds)

    while True:
        try:
            await work()

        except Exception:
            logger.exception(failure)

        await asyncio.sleep(seconds)
