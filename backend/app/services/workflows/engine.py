"""
Running workflows (`docs/guides/workflows.md`).

A run executes the steps of the version it was started with, top to
bottom, saving each step's state and a log line as it goes, so a run
that stops part way (a failure, a cancellation, a restart) keeps what
it finished and `resume` continues from the first unfinished step.

Authorization is decided when a step runs, not when the workflow was
saved: the workflow must still exist and be enabled, its definition
must still check, nodes that need you present refuse runs started by a
schedule or an event, and each node goes through the application
services with their scope, engagement and emergency stop checks. A
node marked `approval` stops the run until the user approves that step.
At most `CONCURRENT` runs execute at once, each step within
`STEP_SECONDS`; a step retries as often as its definition says.
"""

import asyncio

from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Set, Tuple

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError

from app.core.exceptions import InvalidStateError, NotFoundError, PhantomError
from app.core.workflows import NODES, problems
from app.models.research_workflow import ResearchWorkflow, WorkflowRun, WorkflowVersion
from app.services.notifications import notify
from app.services.workflows.steps import StepContext, execute, outcome, simulate
from app.utils.logger import logger


EVENT = 'workflow_run.updated'

CONCURRENT = 2

STEP_SECONDS = 120.0

MAX_LOG = 500

RETRY_DELAY = 1.0

DONE = ('succeeded', 'failed', 'cancelled')


def now() -> datetime:
    return datetime.now(timezone.utc)


def line(level: str, message: str, step: Optional[str] = None) -> Dict[str, Any]:
    return {'at': now().isoformat(), 'level': level, 'step': step, 'message': message[:500]}


class WorkflowEngine:
    """
    Start, execute, approve, cancel and resume runs.
    """

    def __init__(self, container: Any):
        self.container = container
        self.limit = asyncio.Semaphore(CONCURRENT)
        self.tasks: Dict[int, asyncio.Task] = {}
        self.withdrawn: Set[asyncio.Task] = set()
        self.retry_delay = RETRY_DELAY

    async def start(self, workflow_id: int, trigger: str = 'manual', key: Optional[str] = None, dry_run: bool = False) -> Tuple[WorkflowRun, bool]:
        """
        Queue a run of the current version; with a `key` already used by
        this workflow, the earlier run and False.

        Raises:
            NotFoundError: No such workflow.
            InvalidStateError: It is disabled (dry runs excepted) or its
                definition has problems.
        """

        async with self.container.session_factory() as session:
            workflow = await session.get(ResearchWorkflow, workflow_id)

            if workflow is None:
                raise NotFoundError('Workflow', workflow_id)

            if key is not None:
                existing = (await session.execute(select(WorkflowRun).where(WorkflowRun.workflow_id == workflow_id, WorkflowRun.trigger_key == key))).scalar_one_or_none()

                if existing is not None:
                    return existing, False

            if not workflow.enabled and not dry_run:
                raise InvalidStateError('This workflow is disabled', details={'workflow_id': workflow_id})

            found = problems(workflow.steps, workflow.triggers)

            if found:
                raise InvalidStateError('This workflow has problems to fix before it can run', details={'problems': found})

            run = WorkflowRun(
                workflow_id = workflow_id, version = workflow.version, trigger = trigger, trigger_key = key,
                dry_run = dry_run, status = 'queued', state = {}, log = [line('info', f'Queued ({trigger}{", dry run" if dry_run else ""})')], created_at = now(),
            )
            session.add(run)

            try:
                await session.commit()

            except IntegrityError:
                await session.rollback()
                existing = (await session.execute(select(WorkflowRun).where(WorkflowRun.workflow_id == workflow_id, WorkflowRun.trigger_key == key))).scalar_one()

                return existing, False

            await session.refresh(run)

        await self.announce(run)
        self.submit(run.id)

        return run, True

    def submit(self, run_id: int) -> None:
        """
        Execute a run in the background, after its previous execution has
        ended: a cancelled run may be resumed while its last step is still
        finishing, and no step may run twice.
        """

        task = asyncio.get_running_loop().create_task(self.execute(run_id, self.tasks.get(run_id)))
        self.tasks[run_id] = task
        task.add_done_callback(lambda done: self.forget(run_id, done))

    def forget(self, run_id: int, task: asyncio.Task) -> None:
        """
        Drop an execution that has ended.
        """

        self.withdrawn.discard(task)

        if self.tasks.get(run_id) is task:
            del self.tasks[run_id]

    def stopped(self) -> bool:
        """
        Whether the run of the current execution was cancelled, even if it
        has been resumed since.
        """

        return asyncio.current_task() in self.withdrawn

    async def announce(self, run: WorkflowRun) -> None:
        await self.container.bus.emit(EVENT, {'id': run.id, 'workflow_id': run.workflow_id, 'status': run.status})

    async def save(self, run_id: int, state: Dict[str, Any], entries: List[Dict[str, Any]], **values: Any) -> Optional[WorkflowRun]:
        """
        Write progress; None when the run was cancelled meanwhile (then
        only the log and state are kept).
        """

        async with self.container.session_factory() as session:
            run = await session.get(WorkflowRun, run_id)

            if run is None:
                return None

            run.state = dict(state)
            run.log = (list(run.log or []) + entries)[-MAX_LOG:]

            if run.status == 'cancelled' or self.stopped():
                await session.commit()

                return None

            for name, value in values.items():
                setattr(run, name, value)

            await session.commit()
            await session.refresh(run)

        await self.announce(run)

        return run

    async def execute(self, run_id: int, previous: Optional[asyncio.Task] = None) -> None:
        """
        Execute a run once its previous execution, if any, has ended.
        """

        if previous is not None and not previous.done():
            await asyncio.wait({previous})

        async with self.limit:
            try:
                await self.steps(run_id)

            except asyncio.CancelledError:
                raise

            except Exception as error:
                logger.warning('Workflow run %d stopped', run_id, exc_info=True)

                async with self.container.session_factory() as session:
                    run = await session.get(WorkflowRun, run_id)
                    state = dict(run.state or {}) if run else {}

                await self.save(run_id, state, [line('error', f'Stopped: {error}')], status='failed', error=str(error)[:500], finished_at=now())

    async def steps(self, run_id: int) -> None:
        async with self.container.session_factory() as session:
            run = await session.get(WorkflowRun, run_id)

            if run is None or run.status != 'queued' or self.stopped():
                return

            workflow = await session.get(ResearchWorkflow, run.workflow_id)
            version = (await session.execute(select(WorkflowVersion).where(WorkflowVersion.workflow_id == run.workflow_id, WorkflowVersion.version == run.version))).scalar_one_or_none()
            state: Dict[str, Any] = dict(run.state or {})
            trigger, dry_run = run.trigger, run.dry_run

        if workflow is None or version is None:
            await self.save(run_id, state, [line('error', 'The workflow or its version no longer exists')], status='failed', error='missing workflow', finished_at=now())

            return

        if not workflow.enabled and not dry_run:
            await self.save(run_id, state, [line('error', 'The workflow was disabled before this run executed')], status='failed', error='disabled', finished_at=now())

            return

        found = problems(version.steps, version.triggers)

        if found:
            await self.save(run_id, state, [line('error', 'The definition no longer checks: ' + found[0]['message'])], status='failed', error='invalid definition', finished_at=now())

            return

        if await self.save(run_id, state, [line('info', 'Running')], status='running', started_at=now()) is None:
            return

        outputs: Dict[str, Dict[str, Any]] = {ident: (item.get('outputs') or {}) for ident, item in state.items() if item.get('status') == 'succeeded'}

        for step in version.steps:
            ident, kind = step['id'], step['kind']
            spec = NODES[kind]
            current = dict(state.get(ident) or {})

            if current.get('status') == 'succeeded':
                continue

            if spec.attended and trigger != 'manual':
                state[ident] = {**current, 'status': 'failed', 'error': 'needs you present'}
                await self.save(run_id, state, [line('error', f'{spec.title} needs you present and was refused for a {trigger} run', ident)], status='failed', error=f'{ident}: refused for a {trigger} run', finished_at=now())

                return

            if spec.risk == 'approval' and not dry_run and not current.get('approved'):
                state[ident] = {**current, 'status': 'awaiting_approval'}

                if await self.save(run_id, state, [line('warning', f'{spec.title} waits for your approval', ident)], status='awaiting_approval') is not None:
                    async with self.container.session_factory() as session:
                        await notify(session, self.container.bus, 'workflow', f'"{workflow.name}" waits for your approval', f'Step {ident}: {spec.title}', '/workflows', f'workflow_approval:{run_id}:{ident}')

                return

            inputs = {name: outputs.get(source.split('.', 1)[0], {}).get(source.split('.', 1)[1]) for name, source in (step.get('inputs') or {}).items()}
            context = StepContext(self.container, run_id, ident)
            attempts = int(current.get('attempts') or 0)
            allowed = int(step.get('retries') or 0) + 1
            entries: List[Dict[str, Any]] = []

            for attempt in range(1, allowed + 1):
                attempts += 1

                try:
                    action = simulate if dry_run and spec.writes else execute
                    produced = await asyncio.wait_for(action(kind, context, step.get('params') or {}, inputs), STEP_SECONDS)

                except asyncio.CancelledError:
                    raise

                except (PhantomError, asyncio.TimeoutError, ValueError) as error:
                    message = 'timed out' if isinstance(error, asyncio.TimeoutError) else str(error)
                    entries.append(line('error', f'Attempt {attempt} of {allowed} failed: {message}', ident))

                    if attempt == allowed:
                        state[ident] = {'status': 'failed', 'attempts': attempts, 'error': message[:500]}
                        await self.save(run_id, state, entries, status='failed', error=f'{ident}: {message}'[:500], finished_at=now())

                        return

                    await asyncio.sleep(self.retry_delay)

                    if self.stopped():
                        await self.save(run_id, state, entries)

                        return

                    continue

                outputs[ident] = produced
                state[ident] = {'status': 'succeeded', 'attempts': attempts, 'outputs': produced, 'approved': current.get('approved')}
                entries.append(line('info', outcome(kind, spec.title, step.get('params') or {}, inputs, produced, dry_run and spec.writes), ident))
                break

            if await self.save(run_id, state, entries) is None:
                return

        await self.save(run_id, state, [line('info', 'Finished')], status='succeeded', finished_at=now())

    async def approve(self, run_id: int) -> WorkflowRun:
        """
        Approve the step a run waits on and continue it.

        Raises:
            NotFoundError: No such run.
            InvalidStateError: It does not wait for approval.
        """

        async with self.container.session_factory() as session:
            run = await session.get(WorkflowRun, run_id)

            if run is None:
                raise NotFoundError('Workflow run', run_id)

            if run.status != 'awaiting_approval':
                raise InvalidStateError(f'This run is {run.status}', details={'status': run.status})

            state = dict(run.state or {})
            waiting = [ident for ident, item in state.items() if item.get('status') == 'awaiting_approval']

            for ident in waiting:
                state[ident] = {**state[ident], 'status': 'approved', 'approved': True}

            run.state = state
            run.status = 'queued'
            run.log = (list(run.log or []) + [line('info', 'Approved by you', waiting[0] if waiting else None)])[-MAX_LOG:]
            await session.commit()
            await session.refresh(run)

        await self.announce(run)
        self.submit(run.id)

        return run

    async def cancel(self, run_id: int) -> WorkflowRun:
        """
        Stop a run; a step in progress finishes, nothing after it starts.
        """

        async with self.container.session_factory() as session:
            run = await session.get(WorkflowRun, run_id)

            if run is None:
                raise NotFoundError('Workflow run', run_id)

            if run.status in DONE:
                raise InvalidStateError(f'This run is {run.status}', details={'status': run.status})

            running = self.tasks.get(run_id)

            if running is not None:
                self.withdrawn.add(running)

            run.status, run.finished_at = 'cancelled', now()
            run.log = (list(run.log or []) + [line('warning', 'Cancelled by you')])[-MAX_LOG:]
            await session.commit()
            await session.refresh(run)

        await self.announce(run)

        return run

    async def resume(self, run_id: int) -> WorkflowRun:
        """
        Continue a failed or cancelled run from its first unfinished step;
        finished steps keep their outputs and are not run again.
        """

        async with self.container.session_factory() as session:
            run = await session.get(WorkflowRun, run_id)

            if run is None:
                raise NotFoundError('Workflow run', run_id)

            if run.status not in ('failed', 'cancelled'):
                raise InvalidStateError(f'This run is {run.status}', details={'status': run.status})

            run.state = {ident: item for ident, item in (run.state or {}).items() if item.get('status') == 'succeeded'}
            run.status, run.error, run.finished_at = 'queued', None, None
            run.log = (list(run.log or []) + [line('info', 'Resumed by you')])[-MAX_LOG:]
            await session.commit()
            await session.refresh(run)

        await self.announce(run)
        self.submit(run.id)

        return run

    async def stop(self, within: float = 5.0) -> None:
        """
        Let the runs in progress finish their current work for up to
        `within` seconds, then cancel what remains; a run cut off keeps
        the state it last saved and can be resumed.
        """

        pending = [task for task in self.tasks.values() if not task.done()]

        if pending:
            _, pending = await asyncio.wait(pending, timeout=within)

        for task in pending:
            task.cancel()

        if pending:
            await asyncio.wait(pending, timeout=1.0)


def engine(container: Any) -> WorkflowEngine:
    """
    The container's engine, made on first use.
    """

    found = container.__dict__.get('workflow_engine')

    if found is None:
        found = WorkflowEngine(container)
        container.__dict__['workflow_engine'] = found

    return found
