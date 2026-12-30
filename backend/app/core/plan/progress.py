"""
Progress and the finish gate (`docs/roadmap/m11-autonomous-operations.md`):
a pure read of a plan that tells an autonomous operator where it stands.

An operator that dispatches the ready frontier in a loop needs to know when
to stop and when it cannot go on: the plan is *done* when every objective is
final, *won* when any objective is proven, and *stuck* when nothing is ready,
nothing is running, and work still remains — the moment to replan or escalate
rather than spin. This module derives that standing and, for each objective
still in the way, what it is waiting on. It is pure: it reads, never mutates.
"""

from dataclasses import dataclass, field
from typing import List, Optional

from app.core.plan.graph import (
    FINAL,
    OPEN,
    Outcome,
    Plan,
    Status,
    ordered_frontier,
    prereq_reader,
)
from app.core.plan.paths import SEVERITY_ORDER, attack_paths, composite_severity


PROVEN_OUTCOMES = frozenset({Outcome.FINDING, Outcome.OBJECTIVE_MET})

_SEVERITY_RANK = {name: index for index, name in enumerate(SEVERITY_ORDER)}


def _engagement_severity(plan: Plan) -> Optional[str]:
    """
    The worst severity the plan has reached: the worst proven objective, or
    an attack path's composed severity when a chain raises it higher. None
    when nothing proven carries a severity.
    """

    ranks = [
        _SEVERITY_RANK[objective.severity]
        for objective in plan.objectives
        if objective.severity in _SEVERITY_RANK and objective.status == Status.COMPLETED and objective.outcome in PROVEN_OUTCOMES
    ]

    for chain in attack_paths(plan):
        composed = composite_severity(chain)

        if composed in _SEVERITY_RANK:
            ranks.append(_SEVERITY_RANK[composed])

    return SEVERITY_ORDER[max(ranks)] if ranks else None


@dataclass
class Blocker:
    """One objective still in the way, and what it waits on."""

    objective: str
    title:     str
    status:    str
    reason:    str


@dataclass
class Progress:
    """
    Where a plan stands.

    state is the single word an operator acts on: ``empty`` (no objectives),
    ``won`` (done, with a proof), ``done`` (every objective final, none
    proven), ``active`` (work in flight), ``ready`` (work to dispatch) or
    ``stuck`` (work remains but nothing is ready or running — replan).
    """

    total:     int
    pending:   int
    active:    int
    blocked:   int
    completed: int
    cancelled: int
    proven:    int
    ready:     List[str]
    done:      bool
    won:       bool
    stuck:     bool
    state:     str
    severity:  Optional[str] = None
    blockers:  List[Blocker] = field(default_factory=list)


def assess(plan: Plan) -> Progress:
    """
    The plan's standing: counts by status, the ready frontier, whether it is
    done, won or stuck, and what each remaining objective waits on.
    """

    counts = {status: 0 for status in Status}
    proven = 0

    for objective in plan.objectives:
        counts[objective.status] += 1

        if objective.status == Status.COMPLETED and objective.outcome in PROVEN_OUTCOMES:
            proven += 1

    total = len(plan.objectives)
    ready = ordered_frontier(plan)
    active = counts[Status.ACTIVE]

    done = total > 0 and all(objective.status in FINAL for objective in plan.objectives)
    won = proven > 0
    stuck = total > 0 and not done and not ready and active == 0

    if total == 0:
        state = 'empty'
    elif done:
        state = 'won' if won else 'done'
    elif active:
        state = 'active'
    elif ready:
        state = 'ready'
    else:
        state = 'stuck'

    blockers: List[Blocker] = []

    if not done:
        waiting = set(ready)
        waits_on = prereq_reader(plan)

        for objective in plan.objectives:
            if objective.status not in OPEN or objective.id in waiting:
                continue

            reason = waits_on(objective)

            if reason is None:
                # An objective the dispatcher blocked (no input, or an executor
                # error) has its prerequisites met but carries its own reason —
                # surface it so untested or failed work is visible, not silent.
                if objective.status == Status.BLOCKED and objective.blocked_reason:
                    reason = objective.blocked_reason
                else:
                    continue

            blockers.append(Blocker(
                objective = objective.id,
                title = objective.title,
                status = objective.status.value,
                reason = reason,
            ))

    return Progress(
        total = total,
        pending = counts[Status.PENDING],
        active = active,
        blocked = counts[Status.BLOCKED],
        completed = counts[Status.COMPLETED],
        cancelled = counts[Status.CANCELLED],
        proven = proven,
        ready = ready,
        done = done,
        won = won,
        stuck = stuck,
        state = state,
        severity = _engagement_severity(plan),
        blockers = blockers,
    )
