"""
The automated dispatcher (`docs/roadmap/m11-autonomous-operations.md`): the
control loop that drives a plan to completion by itself.

Where an agent-driven dispatch pulls the ready frontier by hand, this loop
pulls it automatically: each tick it re-checks the engagement gate (the
emergency stop), asks `capacity` how many ready objectives the concurrency
ceiling allows, hands each to an **executor**, and records what the executor
proved — so a fact one objective produces unblocks the next on the following
tick, until the finish gate says the plan is done, won or stuck.

The executor is the one thing injected. It is the seam to the outside: an LLM
agent harness, or Autopilot, runs the objective with real tools inside the
engagement's scope and rules, and returns what it proved. This module never
runs a scanner, never widens scope, and never relaxes the gate; it only
decides what may be dispatched and folds the result back into the plan. That
keeps the control flow pure and testable end to end against a stand-in
executor, while the real executor stays the caller's.
"""

import asyncio

from concurrent.futures import Executor as WorkerPool
from dataclasses import dataclass, field
from typing import Awaitable, Callable, Dict, List, Optional, Tuple

from app.core.plan.budget import capacity
from app.core.plan.graph import Fact, Objective, Outcome, Plan, Status, resolved_inputs
from app.core.plan.progress import Progress, assess


PROVEN_OUTCOMES = frozenset({Outcome.FINDING, Outcome.OBJECTIVE_MET})

DEFAULT_MAX_TICKS = 1000
"""A backstop: each dispatched objective becomes final, so the frontier only
shrinks and the loop terminates, but a bound guards against a bad executor."""


@dataclass(frozen=True)
class StepResult:
    """
    What an executor proved for one objective.

    Attributes:
        outcome: The typed outcome — finding, no-finding or objective-met.
        evidence_path: Where the evidence is kept; required for a finding or
            an objective met.
        severity: Severity of the finding, when the outcome is one.
        facts: Facts the objective produced, as (fact id, evidence path);
            only those the objective declared in produces_fact_ids are kept.
    """

    outcome:       Outcome
    evidence_path: Optional[str] = None
    severity:      Optional[str] = None
    facts:         Tuple[Tuple[str, str], ...] = ()


# An executor is handed the objective to run and the won state it starts with
# (required facts that hold, as fact id to evidence path), and returns what it
# proved. It runs inside the engagement's scope and rules; this loop does not.
Executor = Callable[[Objective, Dict[str, str]], StepResult]

# The concurrent dispatcher's executor is the same contract, async: it is
# awaited, so several objectives can be in flight at once.
AsyncExecutor = Callable[[Objective, Dict[str, str]], Awaitable[StepResult]]

# The engagement gate the loop consults before dispatching an objective: given
# the objective, it returns the reason the objective may not run now, or None
# when it may. It is injected and optional — with no gate every ready objective
# is dispatched, as before. `app.core.plan.actions.gate` builds one from the
# engagement's granted action classes and the operator's per-action approvals,
# so a gated action class (a foothold, a C2 session, a destructive step) is
# blocked here rather than run; this module never decides policy itself.
Gate = Callable[[Objective], Optional[str]]


def threaded(execute: Executor) -> AsyncExecutor:
    """
    Run a synchronous executor off the event loop, so `drive_async` gives it
    real parallelism.

    The real tools are blocking: a scanner waits on the network, the access
    judge on captured responses, an agent loop on a model. Awaited directly
    they would each hold the event loop and run one after another despite the
    concurrency ceiling. Wrapped here, each runs in a worker thread, so while
    one waits the others make progress — genuine overlap for the I/O-bound and
    blocking work that fills an engagement, up to `max_active` at once.

    Args:
        execute: The synchronous executor to adapt — a real-tool binding such
            as `header_scan`, `access_probe` or `agent_executor`.

    Returns:
        An async executor for `drive_async` that runs ``execute`` in a thread.
    """

    async def run(objective: Objective, inputs: Dict[str, str]) -> StepResult:
        return await asyncio.to_thread(execute, objective, inputs)

    return run


def pooled(execute: Executor, pool: WorkerPool) -> AsyncExecutor:
    """
    Run a synchronous executor in a caller-supplied worker pool, so
    `drive_async` gives CPU-bound work real parallelism across cores.

    `threaded` overlaps I/O-bound work — a scanner waiting on the network, an
    agent waiting on a model — but work that is genuinely CPU-bound (diffing
    and sequence-matching large response bodies, parsing big documents, running
    signatures over a corpus) does not overlap in threads under the GIL. Handed
    a process pool, this wrapper offloads each objective to a separate process,
    so such work runs on several cores at once, up to `max_active`.

    Because the work crosses a process boundary, both ``execute`` and its
    arguments must be picklable: pass a module-level executor function (not a
    closure or a lambda), and keep the captured inputs to plain data. The probes
    in `app.core.plan.executors` return closures, so they run in `threaded` or a
    thread pool, not in a process pool. The
    pool's lifecycle is the caller's — create it once (`ProcessPoolExecutor`),
    reuse it across the run, and shut it down afterwards. Any pool satisfying
    the `concurrent.futures.Executor` interface works; a `ThreadPoolExecutor`
    gives the same contract without separate processes, for I/O-bound work that
    prefers an explicit bounded pool over `threaded`'s default.

    Args:
        execute: The synchronous executor to offload — a picklable, module-level
            callable with the `Executor` signature.
        pool: The caller-owned worker pool to run it in (a
            `concurrent.futures.ProcessPoolExecutor` for CPU-bound work).

    Returns:
        An async executor for `drive_async` that runs ``execute`` in ``pool``.
    """

    async def run(objective: Objective, inputs: Dict[str, str]) -> StepResult:
        loop = asyncio.get_running_loop()
        return await loop.run_in_executor(pool, execute, objective, inputs)

    return run


@dataclass
class DriveResult:
    """
    The outcome of a dispatcher run.

    Attributes:
        ticks: How many loop iterations ran.
        dispatched: Objective ids dispatched, in order.
        stopped: Whether the engagement gate halted the run.
        progress: The finish-gate reading when the loop ended.
    """

    ticks:      int
    dispatched: List[str] = field(default_factory=list)
    stopped:    bool = False
    progress:   Optional[Progress] = None


def _apply(plan: Plan, objective: Objective, result: StepResult) -> None:
    """
    Fold an executor's result into the plan: complete the objective and
    record the facts it declared.
    """

    if result.outcome in PROVEN_OUTCOMES and not result.evidence_path:
        raise ValueError(f'objective {objective.id!r} proved {result.outcome.value} but gave no evidence path')

    objective.status = Status.COMPLETED
    objective.outcome = result.outcome
    objective.severity = result.severity if result.outcome in PROVEN_OUTCOMES else None
    objective.evidence_path = result.evidence_path

    declared = set(objective.produces_fact_ids)

    for fact_id, evidence_path in result.facts:
        if fact_id in declared and evidence_path:
            plan.facts.append(Fact(id=fact_id, producer_id=objective.id, evidence_path=evidence_path))


def _block(objective: Objective, error: BaseException) -> None:
    """
    Block an objective the executor could not complete — it had no input to
    run on, or it raised while running — recording why.

    An objective that cannot be tested must not read as a clean no-finding, and
    one executor's error must not abandon the run: it is left blocked (an open,
    non-final status) with the reason, so the finish gate reports the plan
    stuck rather than done, and the other work in flight is still observed.
    """

    objective.status = Status.BLOCKED
    objective.blocked_reason = f'executor: {error}'
    objective.outcome = None
    objective.severity = None
    objective.evidence_path = None


def _refuse(objective: Objective, reason: str) -> None:
    """
    Block an objective the engagement gate did not clear, recording the reason
    as given. The executor never runs: a class that was not granted, or a
    destructive step with no human approval, is blocked here — the loop cannot
    grant it — so the finish gate reads the plan stuck rather than quietly
    running an action beyond what the engagement allowed.
    """

    objective.status = Status.BLOCKED
    objective.blocked_reason = reason
    objective.outcome = None
    objective.severity = None
    objective.evidence_path = None


def drive(
    plan:       Plan,
    execute:    Executor,
    *,
    max_active: int = 1,
    stopped:    Optional[Callable[[], bool]] = None,
    gate:       Optional[Gate] = None,
    max_ticks:  int = DEFAULT_MAX_TICKS,
) -> DriveResult:
    """
    Drive a plan to completion, dispatching the ready frontier automatically.

    Each tick re-checks the gate, dispatches as many ready objectives as the
    concurrency ceiling allows, and folds each executor result back in; the
    loop ends when nothing is ready (done or stuck) or the gate halts it.

    Args:
        plan: The plan to drive; it is advanced in place.
        execute: The executor that runs an objective and returns what it
            proved — the seam to the agent or Autopilot.
        max_active: The concurrency ceiling passed to `capacity`.
        stopped: The engagement gate's emergency-stop check, re-read before
            every dispatch; when it returns True the loop halts at once.
        gate: The engagement gate consulted before each objective; when it
            returns a reason the objective is blocked with it and its executor
            never runs. None dispatches every ready objective, as before.
        max_ticks: A safety bound on iterations.

    Returns:
        The run's tally and the finish-gate reading when it ended.
    """

    index = {objective.id: objective for objective in plan.objectives}
    dispatched: List[str] = []
    was_stopped = False
    ticks = 0

    while ticks < max_ticks:
        ticks += 1

        if stopped is not None and stopped():
            was_stopped = True
            break

        frontier = capacity(plan, max_active=max_active).dispatchable

        if not frontier:
            break

        for key in frontier:
            if stopped is not None and stopped():
                was_stopped = True
                break

            objective = index[key]

            if gate is not None and (refusal := gate(objective)) is not None:
                _refuse(objective, refusal)
                continue

            objective.status = Status.ACTIVE

            try:
                _apply(plan, objective, execute(objective, resolved_inputs(plan, objective)))
            except Exception as error:  # noqa: BLE001 — a bad executor or result blocks its objective, not the run
                _block(objective, error)

            dispatched.append(key)

        if was_stopped:
            break

    return DriveResult(ticks=ticks, dispatched=dispatched, stopped=was_stopped, progress=assess(plan))


async def drive_async(
    plan:       Plan,
    execute:    AsyncExecutor,
    *,
    max_active: int = 1,
    stopped:    Optional[Callable[[], bool]] = None,
    gate:       Optional[Gate] = None,
) -> DriveResult:
    """
    Drive a plan with real concurrency: keep up to ``max_active`` objectives
    in flight at once, starting a new ready one the moment a slot frees,
    rather than finishing a whole batch before the next starts — so one slow
    line cannot stall the rest.

    Each objective is marked active when it is launched (so `capacity` counts
    it against the ceiling), and its result is folded in when it finishes,
    which may unblock further objectives for the freed slot. The gate is
    re-checked before launching each objective; when it halts, no new work is
    launched and the loop waits for what is already in flight to settle. A
    drive that is itself cancelled cancels what is in flight and waits for it.

    Args:
        plan: The plan to drive; it is advanced in place.
        execute: The async executor — the seam to the agent or Autopilot.
        max_active: The most objectives in flight at once.
        stopped: The engagement gate's emergency-stop check.
        gate: The engagement gate consulted before each objective; when it
            returns a reason the objective is blocked with it and no turn is
            launched for it. None launches every ready objective, as before.

    Returns:
        The run's tally and the finish-gate reading when it ended.
    """

    index = {objective.id: objective for objective in plan.objectives}
    dispatched: List[str] = []
    was_stopped = False
    rounds = 0
    in_flight: Dict[asyncio.Future, str] = {}

    def gate_open() -> bool:
        return not (stopped is not None and stopped())

    try:
        while True:
            rounds += 1

            if gate_open():
                # Fill every free slot with ready, not-yet-running objectives.
                for key in capacity(plan, max_active=max_active).dispatchable:
                    if not gate_open():
                        was_stopped = True
                        break

                    objective = index[key]

                    if gate is not None and (refusal := gate(objective)) is not None:
                        _refuse(objective, refusal)
                        continue

                    objective.status = Status.ACTIVE
                    task = asyncio.ensure_future(execute(objective, resolved_inputs(plan, objective)))
                    in_flight[task] = key
                    dispatched.append(key)
            else:
                was_stopped = True

            if not in_flight:
                break

            done, _pending = await asyncio.wait(in_flight, return_when=asyncio.FIRST_COMPLETED)

            for task in done:
                objective = index[in_flight.pop(task)]

                try:
                    _apply(plan, objective, task.result())
                except asyncio.CancelledError:
                    _block(objective, RuntimeError('it was cancelled'))
                except Exception as error:  # noqa: BLE001 — a bad executor or result blocks its objective, not the run
                    _block(objective, error)
    finally:
        for task, key in in_flight.items():
            task.cancel()
            _block(index[key], RuntimeError('the run was cancelled'))

        if in_flight:
            await asyncio.gather(*in_flight, return_exceptions=True)

    return DriveResult(ticks=rounds, dispatched=dispatched, stopped=was_stopped, progress=assess(plan))
