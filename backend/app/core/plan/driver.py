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
   cancelled turn's objective is left blocked, never recorded as tested.
2. **The model's word is not evidence.** A turn that claims a finding is not
   believed on its say-so: the evidence file it names must actually exist, and
   the finding stays *unconfirmed* — blocked, not completed — until an injected
   verifier (Phantom re-running its own detector) confirms it. A turn that
   checked and found nothing (`NO_FINDING`) needs no verification; it completes.
3. **A budget bounds the run.** A step and/or token budget caps the work; when
   it is exhausted the loop stops launching and blocks the objectives it did
   not reach with a budget reason, so the plan reads as stopped-on-budget, not
   falsely done.

Like the dispatcher, this module runs no tools and never widens scope: the
agent turn, the verifier and the token meter are all injected — the seam to the
provider runtime — so the loop stays pure and testable end to end against
stand-ins, while the real turn, re-verification and metering stay the caller's.
"""

import asyncio

from dataclasses import dataclass, field
from pathlib import Path
from typing import Awaitable, Callable, Dict, List, Optional, Set

from app.core.plan.budget import capacity
from app.core.plan.dispatcher import PROVEN_OUTCOMES, StepResult, _apply
from app.core.plan.executors import AgentBrief
from app.core.plan.graph import Objective, Plan, Status, resolved_inputs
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
            it; the driver only reads it. Required for ``max_tokens`` to bite.
    """

    max_steps:  Optional[int] = None
    max_tokens: Optional[int] = None
    spent:      Optional[Callable[[], int]] = None

    def exhausted(self, steps: int) -> Optional[str]:
        """
        The reason the budget is spent, or None while it is not.
        """

        if self.max_steps is not None and steps >= self.max_steps:
            return f'step budget of {self.max_steps} reached'

        if self.max_tokens is not None and self.spent is not None and self.spent() >= self.max_tokens:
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


async def _run(
    objective: Objective,
    inputs:    Dict[str, str],
    turn:      AgentTurn,
    verify:    Optional[Verify],
) -> _Resolution:
    """
    Run one objective's turn and decide what it resolved to, applying rule 2:
    a claimed finding is trusted only with a real evidence file that Phantom
    re-verifies; nothing claimed (a clean no-finding) is taken at its word.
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
        return _Resolution(apply=result)

    if not result.evidence_path or not Path(result.evidence_path).exists():
        return _Resolution(
            block       = f'unconfirmed: {objective.id} claimed {result.outcome.value} with no evidence file on disk',
            unconfirmed = True,
        )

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


async def _until_stopped(stopped: Callable[[], bool], poll: float) -> None:
    """Resolve once the emergency stop is pulled, re-reading it every ``poll``."""

    while not stopped():
        await asyncio.sleep(poll)


async def operate(
    plan:   Plan,
    turn:   AgentTurn,
    *,
    verify:     Optional[Verify] = None,
    max_active: int = 1,
    stopped:    Optional[Callable[[], bool]] = None,
    budget:     Optional[Budget] = None,
    poll:       float = DEFAULT_POLL,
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
        max_active: The most turns in flight at once.
        stopped: The engagement gate's emergency-stop check. While turns are in
            flight it is also watched every ``poll`` seconds, so a stop cancels
            them promptly.
        budget: The step and/or token ceiling; its exhaustion halts dispatch.
        poll: How often to re-read ``stopped`` while awaiting turns.

    Returns:
        The run's tally — what was dispatched, confirmed, left unconfirmed,
        whether a stop or a budget ended it — and the finish-gate reading.
    """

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
                    objective.status = Status.ACTIVE
                    steps += 1
                    task = asyncio.ensure_future(_run(objective, resolved_inputs(plan, objective), turn, verify))
                    in_flight[task] = key
                    out.dispatched.append(key)

                    if budget is not None and (budget_reason := budget.exhausted(steps)) is not None:
                        out.budget_exhausted = True
                        break

            if out.stopped:
                # Rule 1: cancel the turns in flight; a halt does not wait them out.
                await _cancel(in_flight, index)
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
                await _cancel(in_flight, index)
                break

            for task in done:
                objective = index[in_flight.pop(task)]
                error = task.exception()

                if error is not None:
                    _block(objective, f'executor: {error}')
                else:
                    _resolve(plan, objective, task.result(), out)

        if out.budget_exhausted:
            # Rule 3: the ready work the budget stopped us reaching is blocked,
            # with the reason, so the plan does not read as cleanly finished.
            for key in capacity(plan, max_active=max_active).dispatchable:
                _block(index[key], f'budget: {budget_reason}')
    finally:
        if watcher is not None and not watcher.done():
            watcher.cancel()

            try:
                await watcher
            except asyncio.CancelledError:
                pass

    out.progress = assess(plan)

    return out


async def _cancel(in_flight: Dict[asyncio.Future, str], index: Dict[str, Objective]) -> None:
    """
    Cancel every turn in flight and block its objective as stopped — rule 1.
    """

    for task in in_flight:
        task.cancel()

    await asyncio.gather(*in_flight, return_exceptions=True)

    for objective_id in in_flight.values():
        _block(index[objective_id], 'stopped: emergency stop cancelled the turn')

    in_flight.clear()
