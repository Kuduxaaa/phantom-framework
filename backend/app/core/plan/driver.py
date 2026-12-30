"""
The production driver behind the agent executor
(`docs/roadmap/m11-autonomous-operations.md`): the loop that drives a plan to
completion with a real LLM agent turn, under the three rules an autonomous run
must hold that the bare dispatcher does not.

`dispatcher.drive_async` is the pure control loop — it fills the ready frontier,
folds each result back, and on an emergency stop *drains* the work already in
flight. That is right for a scanner binding, but an agent turn is a live model
call that can run for minutes and spend real budget, so this driver adds the
three things the roadmap requires of it, and nothing else:

1. **Stop cancels the running turn.** The emergency stop does not wait an
   in-flight turn out; it cancels it, so a halt reaches the model promptly. A
   cancelled turn's objective is left blocked, never recorded as tested. One
   that had already finished keeps its result. A run that is itself cancelled
   ends its turns the same way before it goes.
2. **The model's word is not evidence.** A turn that claims a finding is not
   believed on its say-so: the evidence file it names must be a real file in
   the evidence directory the caller gives, as must that of every fact, and
   the finding stays *unconfirmed* — blocked, not completed — until an injected
   verifier (Phantom re-running its own detector) confirms it. A turn that
   checked and found nothing (`NO_FINDING`) needs no verification; it completes.
3. **A budget bounds the run.** A step and/or token budget caps the work; when
   it is exhausted the loop stops launching and blocks every ready objective it
   did not reach with a budget reason, so the plan reads as stopped-on-budget, not
   falsely done.

Like the dispatcher, this module runs no tools and never widens scope: the
agent turn, the verifier and the token meter are all injected — the seam to the
provider runtime — so the loop stays pure and testable end to end against
stand-ins, while the real turn, re-verification and metering stay the caller's.
"""

import asyncio

from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Awaitable, Callable, Dict, List, Optional, Set, Union

from app.core.exceptions import InvalidValueError
from app.core.plan.budget import capacity
from app.core.plan.dispatcher import Gate, PROVEN_OUTCOMES, StepResult, _apply
from app.core.plan.executors import AgentBrief
from app.core.plan.graph import Objective, Plan, Status, ordered_frontier, resolved_inputs
from app.core.plan.progress import Progress, assess


# A production agent turn is handed a brief and returns what it proved, as a
# StepResult (a NO_FINDING when it checked and found nothing), or None when it
# got nowhere. It is async and cancellable: when the driver cancels it on an
# emergency stop, the implementation must stop the underlying model call.
AgentTurn = Callable[[AgentBrief], Awaitable[Optional[StepResult]]]

# Phantom's independent re-check of a claimed finding: given the objective and
# the turn's result, it re-runs the real detector over the named evidence and
# returns whether the finding holds. Until it does, the finding is unconfirmed.
Verify = Callable[[Objective, StepResult], Awaitable[bool]]

STOPPED = 'stopped: emergency stop cancelled the turn'

DEFAULT_POLL = 0.05
"""How often the stop watcher re-reads the gate while turns are in flight, so a
stop cancels them without waiting for the next one to finish on its own."""


@dataclass(frozen=True)
class Budget:
    """
    The ceiling an autonomous run may spend.

    Attributes:
        max_steps: The most objectives the run may dispatch, or None for no
            step cap.
        max_tokens: The most tokens the run may spend across its turns, or None
            for no token cap. Read through ``spent``.
        spent: Returns the cumulative tokens spent so far — the provider tracks
            it; the driver only reads it. Required with ``max_tokens``.

    Raises:
        InvalidValueError: A token cap without a way to read what is spent,
            which would be no cap at all.
    """

    max_steps:  Optional[int] = None
    max_tokens: Optional[int] = None
    spent:      Optional[Callable[[], int]] = None

    def __post_init__(self) -> None:
        if self.max_tokens is not None and self.spent is None:
            raise InvalidValueError('A token budget needs a way to read the tokens spent', details={'field': 'spent'})

    def exhausted(self, steps: int) -> Optional[str]:
        """
        The reason the budget is spent, or None while it is not.
        """

        if self.max_steps is not None and steps >= self.max_steps:
            return f'step budget of {self.max_steps} reached'

        if self.max_tokens is not None and self.spent() >= self.max_tokens:
            return f'token budget of {self.max_tokens} reached'

        return None


@dataclass
class AutonomousResult:
    """
    The outcome of a production driver run.

    Attributes:
        dispatched: Objective ids dispatched, in order.
        confirmed: Ids whose finding was re-verified by Phantom and completed.
        unconfirmed: Ids whose turn claimed a finding that re-verification (or a
            missing evidence file) did not confirm — left blocked, not trusted.
        stopped: Whether the emergency stop cancelled in-flight turns.
        budget_exhausted: Whether a step or token budget halted dispatch.
        progress: The finish-gate reading when the loop ended.
    """

    dispatched:       List[str] = field(default_factory=list)
    confirmed:        List[str] = field(default_factory=list)
    unconfirmed:      List[str] = field(default_factory=list)
    stopped:          bool = False
    budget_exhausted: bool = False
    progress:         Optional[Progress] = None


@dataclass
class _Resolution:
    """What one turn resolved to, for the driver to fold back."""

    apply:       Optional[StepResult] = None
    block:       Optional[str] = None
    proven:      bool = False
    unconfirmed: bool = False


def _block(objective: Objective, reason: str) -> None:
    """
    Block an objective the run did not complete — cancelled, over budget, or a
    finding that re-verification did not confirm — recording why, so the finish
    gate reads the plan stuck rather than done.
    """

    objective.status = Status.BLOCKED
    objective.blocked_reason = reason
    objective.outcome = None
    objective.severity = None
    objective.evidence_path = None


def _kept(path: Optional[str], root: Optional[Path]) -> bool:
    """
    Whether evidence is a regular file inside the evidence directory, wherever
    links lead. Without a directory nothing is.
    """

    if not path or root is None:
        return False

    try:
        found = Path(path).resolve(strict=True)

        return found.is_file() and found.is_relative_to(root.resolve(strict=True))

    except (OSError, ValueError, RuntimeError):
        return False


async def _run(
    objective: Objective,
    inputs:    Dict[str, str],
    turn:      AgentTurn,
    verify:    Optional[Verify],
    root:      Optional[Path],
) -> _Resolution:
    """
    Run one objective's turn and decide what it resolved to, applying rule 2:
    a claimed finding is trusted only with a real evidence file that Phantom
    re-verifies; nothing claimed (a clean no-finding) is taken at its word, but
    it carries no facts. A fact whose own evidence is no such file is left out.
    """

    brief = AgentBrief(
        objective = objective.id,
        title     = objective.title,
        phase     = objective.phase,
        won_state = dict(inputs),
    )

    result = await turn(brief)

    if result is None:
        return _Resolution(block=f'agent: made no progress on {objective.id}')

    if result.outcome not in PROVEN_OUTCOMES:
        return _Resolution(apply=replace(result, facts=()))

    if not _kept(result.evidence_path, root):
        return _Resolution(
            block       = f'unconfirmed: {objective.id} claimed {result.outcome.value} with no evidence file in the evidence directory',
            unconfirmed = True,
        )

    result = replace(result, facts=tuple((fact, path) for fact, path in result.facts if _kept(path, root)))

    confirmed = bool(await verify(objective, result)) if verify is not None else False

    if not confirmed:
        return _Resolution(
            block       = f'unconfirmed: {objective.id} claimed {result.outcome.value} but Phantom did not re-verify it',
            unconfirmed = True,
        )

    return _Resolution(apply=result, proven=True)


def _resolve(plan: Plan, objective: Objective, resolution: _Resolution, out: AutonomousResult) -> None:
    """Fold one turn's resolution into the plan and the tally."""

    if resolution.block is not None:
        _block(objective, resolution.block)

        if resolution.unconfirmed:
            out.unconfirmed.append(objective.id)

        return

    _apply(plan, objective, resolution.apply)

    if resolution.proven:
        out.confirmed.append(objective.id)


def _fold(plan: Plan, objective: Objective, task: asyncio.Future, out: AutonomousResult) -> None:
    """Fold one finished turn in; one that broke or was cancelled blocks its objective only."""

    if task.cancelled():
        _block(objective, 'stopped: the turn was cancelled')
    elif (error := task.exception()) is not None:
        _block(objective, f'executor: {error}')
    else:
        _resolve(plan, objective, task.result(), out)


async def _until_stopped(stopped: Callable[[], bool], poll: float) -> None:
    """Resolve once the emergency stop is pulled, re-reading it every ``poll``."""

    while not stopped():
        await asyncio.sleep(poll)


async def operate(
    plan:   Plan,
    turn:   AgentTurn,
    *,
    verify:        Optional[Verify] = None,
    evidence_root: Optional[Union[str, Path]] = None,
    max_active:    int = 1,
    stopped:       Optional[Callable[[], bool]] = None,
    gate:          Optional[Gate] = None,
    budget:        Optional[Budget] = None,
    poll:          float = DEFAULT_POLL,
) -> AutonomousResult:
    """
    Drive a plan to completion with a real agent turn, under the three rules.

    Each round fills the ready frontier up to ``max_active`` turns in flight,
    folds each finished turn back in — a finding only once re-verified — and
    stops launching when the gate shuts or the budget is spent. A pulled gate
    cancels the turns still running rather than waiting them out; an exhausted
    budget leaves the work it did not reach blocked with a reason.

    Args:
        plan: The plan to drive; it is advanced in place.
        turn: The async agent turn — the seam to the provider runtime. It must
            be cancellable: when the driver cancels it on a stop, the model call
            must stop.
        verify: Phantom's independent re-check of a claimed finding. A finding
            is left unconfirmed (blocked) until it returns True; with no
            verifier given, no claimed finding is ever confirmed.
        evidence_root: The directory evidence is kept in. A claimed finding or
            fact counts only when its evidence is a regular file in there; with
            no directory given, none does.
        max_active: The most turns in flight at once.
        stopped: The engagement gate's emergency-stop check. While turns are in
            flight it is also watched every ``poll`` seconds, so a stop cancels
            them promptly.
        gate: The engagement gate consulted before each objective (see
            `app.core.plan.actions.gate`). When it returns a reason the
            objective is blocked with it and no turn is launched — an action
            class the engagement did not grant, or a destructive step with no
            human approval, never runs. None launches every ready objective, so
            callers that pass no gate are unaffected.
        budget: The step and/or token ceiling; its exhaustion halts dispatch.
        poll: How often to re-read ``stopped`` while awaiting turns.

    Returns:
        The run's tally — what was dispatched, confirmed, left unconfirmed,
        whether a stop or a budget ended it — and the finish-gate reading.
    """

    root = Path(evidence_root) if evidence_root is not None else None
    index = {objective.id: objective for objective in plan.objectives}
    out = AutonomousResult()
    steps = 0
    budget_reason: Optional[str] = None
    in_flight: Dict[asyncio.Future, str] = {}
    watcher: Optional[asyncio.Future] = (
        asyncio.ensure_future(_until_stopped(stopped, poll)) if stopped is not None else None
    )

    try:
        while True:
            if stopped is not None and stopped():
                out.stopped = True
            elif budget is not None and (budget_reason := budget.exhausted(steps)) is not None:
                out.budget_exhausted = True
            else:
                for key in capacity(plan, max_active=max_active).dispatchable:
                    objective = index[key]

                    if gate is not None and (refusal := gate(objective)) is not None:
                        _block(objective, refusal)
                        continue

                    objective.status = Status.ACTIVE
                    steps += 1
                    task = asyncio.ensure_future(_run(objective, resolved_inputs(plan, objective), turn, verify, root))
                    in_flight[task] = key
                    out.dispatched.append(key)

                    if budget is not None and (budget_reason := budget.exhausted(steps)) is not None:
                        out.budget_exhausted = True
                        break

            if out.stopped:
                # Rule 1: cancel the turns in flight; a halt does not wait them out.
                await _cancel(plan, in_flight, index, out, STOPPED)
                break

            if not in_flight:
                break

            waiting: Set[asyncio.Future] = set(in_flight)

            if watcher is not None and not watcher.done():
                waiting.add(watcher)

            done, _pending = await asyncio.wait(waiting, return_when=asyncio.FIRST_COMPLETED)

            if watcher is not None and watcher in done:
                # The stop was pulled while turns were running: cancel them now.
                out.stopped = True
                await _cancel(plan, in_flight, index, out, STOPPED)
                break

            for task in done:
                _fold(plan, index[in_flight.pop(task)], task, out)

        if out.budget_exhausted:
            # Rule 3: the ready work the budget stopped us reaching is blocked,
            # with the reason, so the plan does not read as cleanly finished.
            for key in ordered_frontier(plan):
                _block(index[key], f'budget: {budget_reason}')
    finally:
        if in_flight:
            await _cancel(plan, in_flight, index, out, 'stopped: the run was cancelled')

        if watcher is not None and not watcher.done():
            watcher.cancel()

            try:
                await watcher
            except asyncio.CancelledError:
                pass

    out.progress = assess(plan)

    return out


async def _cancel(plan: Plan, in_flight: Dict[asyncio.Future, str], index: Dict[str, Objective], out: AutonomousResult, reason: str) -> None:
    """
    End every turn in flight and block its objective — rule 1. A turn that had
    finished before the stop is folded in like any other.
    """

    finished = {task for task in in_flight if task.done()}

    for task in in_flight:
        task.cancel()

    try:
        await asyncio.gather(*in_flight, return_exceptions=True)
    finally:
        for task, objective_id in in_flight.items():
            if task in finished:
                _fold(plan, index[objective_id], task, out)
            else:
                _block(index[objective_id], reason)

        in_flight.clear()
