"""
Parallel dispatch and budget accounting
(`docs/roadmap/m11-autonomous-operations.md`, PARALLELISM): how many ready
objectives an operator may run at once, and the request budget each gets.

The ready frontier is independent by construction — being ready means no
objective in it waits on another — so more than one line of work can run at
the same time. This module is the pure accounting a dispatcher consults: how
many concurrency slots are free, which ready objectives fill them in dispatch
order, and the fair share of a shared request budget each concurrent line
gets, so one line cannot starve the rest. It decides nothing and runs
nothing; it never widens scope or the request budget, which the engagement
gate still owns.
"""

from dataclasses import dataclass, field
from typing import List, Optional

from app.core.plan.graph import Plan, Status, ordered_frontier


@dataclass
class Capacity:
    """
    What a plan may dispatch right now.

    Attributes:
        active: Objectives already in flight.
        max_active: The concurrency ceiling asked for.
        slots: Free concurrency slots (max_active minus active, never below 0).
        dispatchable: Ready objectives that fit the free slots, in dispatch
            order — independent of one another, so they may run in parallel.
        lanes: Concurrent lines once the dispatchable ones start
            (active + dispatchable).
        per_objective_requests: The shared request budget divided evenly
            among the lanes (floored), so no line starves the rest; None when
            no budget was given or there are no lanes.
    """

    active:                  int
    max_active:              int
    slots:                   int
    dispatchable:            List[str] = field(default_factory=list)
    lanes:                   int = 0
    per_objective_requests:  Optional[int] = None


def capacity(plan: Plan, max_active: int = 1, request_budget: Optional[int] = None) -> Capacity:
    """
    How many ready objectives may be dispatched now, and the fair request
    share each concurrent line gets.

    Args:
        plan: The plan to read.
        max_active: The most objectives allowed in flight at once (>= 1).
        request_budget: A shared request budget to divide evenly among the
            concurrent lines, if the caller tracks one.

    Returns:
        The dispatchable frontier and the per-line budget share.
    """

    ceiling = max(1, max_active)
    active = sum(1 for objective in plan.objectives if objective.status == Status.ACTIVE)
    slots = max(0, ceiling - active)
    dispatchable = ordered_frontier(plan)[:slots]
    lanes = active + len(dispatchable)

    share: Optional[int] = None

    if request_budget is not None and lanes > 0:
        share = max(0, request_budget) // lanes

    return Capacity(
        active = active,
        max_active = ceiling,
        slots = slots,
        dispatchable = dispatchable,
        lanes = lanes,
        per_objective_requests = share,
    )
