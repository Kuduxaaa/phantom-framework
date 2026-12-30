"""
The operation-plan graph: pure validation, the ready frontier, and fact
invalidation (`docs/roadmap/m11-autonomous-operations.md`).

An operation plan is a graph of bounded objectives. Edges express real
prerequisites, not advice: an objective is dispatched only once every
prerequisite is satisfied. Three prerequisite forms combine:

- ``blocked_by``: every listed objective must be completed.
- ``any_of``: from each group, at least one objective must be completed.
- ``required_fact_ids``: each fact must have a completed producer and
  recorded evidence.

Phase, priority and parentage explain the work; they never substitute for a
prerequisite. Only a leaf objective (one with no children) is executable; a
parent is an umbrella that is met when its children finish.

Everything here is pure: functions read the graph and return facts about it
or raise, and never mutate. The plan service applies the transitions they
describe to persistence.
"""

from dataclasses import dataclass, field
from enum import Enum
from typing import Callable, Dict, List, Optional, Sequence, Set, Tuple

from app.core.exceptions import InvalidValueError


class Status(str, Enum):
    """
    Where an objective is in its life.
    """

    PENDING = 'pending'
    BLOCKED = 'blocked'
    ACTIVE = 'active'
    COMPLETED = 'completed'
    CANCELLED = 'cancelled'


class Outcome(str, Enum):
    """
    What a completed objective produced.
    """

    FINDING = 'finding'
    NO_FINDING = 'no-finding'
    OBJECTIVE_MET = 'objective-met'


OPEN = frozenset({Status.PENDING, Status.BLOCKED, Status.ACTIVE})
"""Statuses from which an objective can still change."""

FINAL = frozenset({Status.COMPLETED, Status.CANCELLED})
"""Statuses an objective does not leave."""


@dataclass(frozen=True)
class Prereqs:
    """
    What must hold before an objective is ready.
    """

    blocked_by:        Tuple[str, ...] = ()
    any_of:            Tuple[Tuple[str, ...], ...] = ()
    required_fact_ids: Tuple[str, ...] = ()


@dataclass
class Objective:
    """
    One bounded objective of a plan.
    """

    id:                str
    title:             str
    prereqs:           Prereqs = field(default_factory=Prereqs)
    produces_fact_ids: Tuple[str, ...] = ()
    parent_id:         Optional[str] = None
    phase:             Optional[str] = None
    priority:          int = 0
    status:            Status = Status.PENDING
    outcome:           Optional[Outcome] = None
    severity:          Optional[str] = None
    evidence_path:     Optional[str] = None
    blocked_reason:    Optional[str] = None


@dataclass
class Fact:
    """
    A recorded fact: a value an objective produced, backed by evidence.
    """

    id:            str
    producer_id:   str
    evidence_path: str
    revoked:       bool = False


@dataclass
class Plan:
    """
    A plan: its objectives and the facts recorded so far.
    """

    objectives: List[Objective]
    facts:      List[Fact] = field(default_factory=list)


def by_id(objectives: Sequence[Objective]) -> Dict[str, Objective]:
    """
    Objectives keyed by id.
    """

    return {objective.id: objective for objective in objectives}


def _parents(objectives: Sequence[Objective]) -> Set[str]:
    """
    The ids that are some objective's parent (so they are not leaves).
    """

    return {objective.parent_id for objective in objectives if objective.parent_id is not None}


def _dependencies(objective: Objective) -> List[str]:
    """
    Every objective id this one waits on, across blocked_by and any_of.
    """

    deps = list(objective.prereqs.blocked_by)

    for group in objective.prereqs.any_of:
        deps.extend(group)

    return deps


def validate(objectives: Sequence[Objective]) -> None:
    """
    Check a submitted graph before it is committed.

    Raises:
        InvalidValueError: An id is empty or duplicated; a prerequisite,
            any_of group or parent names an unknown or self id; an any_of
            group is empty; a required fact has no producer; or the
            dependency or parent graph has a cycle.
    """

    ids: Set[str] = set()

    for objective in objectives:
        key = (objective.id or '').strip()

        if not key:
            raise InvalidValueError('An objective needs a non-empty id', details={'field': 'id'})

        if key in ids:
            raise InvalidValueError(f'Duplicate objective id {objective.id!r}', details={'field': 'id'})

        ids.add(key)

    produced: Set[str] = set()

    for objective in objectives:
        produced.update(objective.produces_fact_ids)

    for objective in objectives:
        for ref in _dependencies(objective):
            if ref not in ids:
                raise InvalidValueError(f'Objective {objective.id!r} waits on unknown objective {ref!r}', details={'field': 'prereqs'})

            if ref == objective.id:
                raise InvalidValueError(f'Objective {objective.id!r} cannot wait on itself', details={'field': 'prereqs'})

        for group in objective.prereqs.any_of:
            if not group:
                raise InvalidValueError(f'Objective {objective.id!r} has an empty any_of group', details={'field': 'any_of'})

        for fact_id in objective.prereqs.required_fact_ids:
            if fact_id not in produced:
                raise InvalidValueError(f'Objective {objective.id!r} requires fact {fact_id!r}, which no objective produces', details={'field': 'required_fact_ids'})

        if objective.parent_id is not None:
            if objective.parent_id not in ids:
                raise InvalidValueError(f'Objective {objective.id!r} names unknown parent {objective.parent_id!r}', details={'field': 'parent_id'})

            if objective.parent_id == objective.id:
                raise InvalidValueError(f'Objective {objective.id!r} cannot be its own parent', details={'field': 'parent_id'})

    _no_cycle(objectives, _dependencies, 'prerequisite', 'prereqs')
    _no_cycle(objectives, lambda objective: [objective.parent_id] if objective.parent_id else [], 'parent', 'parent')


def _no_cycle(objectives: Sequence[Objective], edges: Callable[[Objective], List[Optional[str]]], kind: str, field: str) -> None:
    """
    Refuse a cycle in a graph whose edges `edges` names.

    Raises:
        InvalidValueError: The graph has a cycle.
    """

    index = by_id(objectives)
    colour: Dict[str, int] = {}

    def visit(start: str) -> None:
        """
        Iterative depth-first search; 1 marks the active path, 2 done.
        """

        stack: List[Tuple[str, bool]] = [(start, False)]

        while stack:
            node, leaving = stack.pop()

            if leaving:
                colour[node] = 2

                continue

            if colour.get(node) == 2:
                continue

            colour[node] = 1
            stack.append((node, True))

            for nxt in edges(index[node]):
                if nxt is None:
                    continue

                if colour.get(nxt) == 1:
                    raise InvalidValueError(f'The {kind} graph has a cycle through {nxt!r}', details={'field': field})

                if colour.get(nxt) != 2:
                    stack.append((nxt, False))

    for objective in objectives:
        if colour.get(objective.id) != 2:
            visit(objective.id)


def _satisfied_facts(plan: Plan, completed: Callable[[str], bool]) -> Set[str]:
    """
    Fact ids that currently hold: recorded, not revoked, with a completed
    producer and a recorded evidence path.
    """

    return {
        fact.id
        for fact in plan.facts
        if not fact.revoked and fact.evidence_path and completed(fact.producer_id)
    }


def _prereqs_met(objective: Objective, completed: Callable[[str], bool], facts: Set[str]) -> Optional[str]:
    """
    Why an objective's prerequisites are not met, or None when they are.
    """

    for ref in objective.prereqs.blocked_by:
        if not completed(ref):
            return f'waiting on {ref}'

    for group in objective.prereqs.any_of:
        if not any(completed(ref) for ref in group):
            return f'waiting on one of {", ".join(group)}'

    for fact_id in objective.prereqs.required_fact_ids:
        if fact_id not in facts:
            return f'needs fact {fact_id}'

    return None


def prereq_reader(plan: Plan) -> Callable[[Objective], Optional[str]]:
    """
    `prereq_reason` for many objectives of one plan: what holds is worked out
    once, not again for every objective. It describes the plan as it stands
    now, so read it before the plan changes.
    """

    index = by_id(plan.objectives)

    def completed(ref: str) -> bool:
        return ref in index and index[ref].status == Status.COMPLETED

    facts = _satisfied_facts(plan, completed)

    return lambda objective: _prereqs_met(objective, completed, facts)


def prereq_reason(plan: Plan, objective: Objective) -> Optional[str]:
    """
    Why an objective's prerequisites are not met, or None when they are,
    ignoring the objective's own status and whether it is a leaf.
    """

    return prereq_reader(plan)(objective)


def unmet(plan: Plan, objective: Objective) -> Optional[str]:
    """
    Why an objective is not ready, or None when it is a ready leaf. A
    non-pending objective, or one with children, is never ready.
    """

    if objective.status != Status.PENDING:
        return f'status is {objective.status.value}'

    if objective.id in _parents(plan.objectives):
        return 'has children'

    return prereq_reason(plan, objective)


def prereqs_satisfied(plan: Plan, objective: Objective) -> bool:
    """
    Whether an objective's prerequisites all hold right now, ignoring its
    status and whether it is a leaf — the test the plan service uses to
    move an objective between pending and blocked.
    """

    return prereq_reason(plan, objective) is None


def ready_frontier(plan: Plan) -> List[str]:
    """
    The ids of the pending leaf objectives whose prerequisites are all
    satisfied — the objectives the orchestrator may dispatch now, in the
    order they were given.
    """

    parents = _parents(plan.objectives)
    reason = prereq_reader(plan)

    return [
        objective.id
        for objective in plan.objectives
        if objective.status == Status.PENDING and objective.id not in parents and reason(objective) is None
    ]


def ordered_frontier(plan: Plan) -> List[str]:
    """
    The ready frontier in dispatch order: higher priority first, then the
    order the objectives were committed in. All of them are independent —
    being ready means none waits on another — so the orchestrator may run
    them in this order, or in parallel within its budget.
    """

    position = {objective.id: index for index, objective in enumerate(plan.objectives)}
    priority = by_id(plan.objectives)

    return sorted(ready_frontier(plan), key=lambda key: (-priority[key].priority, position[key]))


def resolved_inputs(plan: Plan, objective: Objective) -> Dict[str, str]:
    """
    The facts an objective requires that currently hold, as fact id to
    evidence path — the won state an executor starts the objective with.
    """

    index = by_id(plan.objectives)

    def completed(ref: str) -> bool:
        return ref in index and index[ref].status == Status.COMPLETED

    required = set(objective.prereqs.required_fact_ids)

    return {
        fact.id: fact.evidence_path
        for fact in plan.facts
        if fact.id in required and not fact.revoked and fact.evidence_path and completed(fact.producer_id)
    }


def met_parents(plan: Plan) -> List[str]:
    """
    The ids of parent objectives, still open, all of whose children have
    reached a final status — candidates to mark objective-met. A parent
    with no open child but at least one completed child qualifies; a parent
    whose every child was cancelled does not.
    """

    index = by_id(plan.objectives)
    children: Dict[str, List[Objective]] = {}

    for objective in plan.objectives:
        if objective.parent_id is not None and objective.parent_id in index:
            children.setdefault(objective.parent_id, []).append(objective)

    met: List[str] = []

    for parent_id, kids in children.items():
        parent = index[parent_id]

        if parent.status not in OPEN:
            continue

        if all(kid.status in FINAL for kid in kids) and any(kid.status == Status.COMPLETED for kid in kids):
            met.append(parent_id)

    return met


def invalidate_fact(plan: Plan, fact_id: str) -> Set[str]:
    """
    The ids of the objectives that must become blocked when `fact_id` is
    revoked: the completed or active objectives that lose their last
    satisfying route, and, transitively, those that depended on a fact one
    of them produced. An objective that keeps a satisfied route — another
    any_of member, or an alternative fact producer — stays valid.

    Returns:
        The ids to block. Empty when nothing depended on the fact.
    """

    index = by_id(plan.objectives)
    blocked: Set[str] = set()
    gone = {fact_id}

    def completed(ref: str) -> bool:
        return ref in index and index[ref].status == Status.COMPLETED and ref not in blocked

    def available() -> Set[str]:
        return {
            fact.id
            for fact in plan.facts
            if fact.id not in gone and not fact.revoked and fact.evidence_path and completed(fact.producer_id)
        }

    changed = True

    while changed:
        changed = False
        facts = available()

        for objective in plan.objectives:
            if objective.id in blocked or objective.status not in (Status.COMPLETED, Status.ACTIVE):
                continue

            if _prereqs_met(objective, completed, facts) is not None:
                blocked.add(objective.id)
                gone.update(objective.produces_fact_ids)
                changed = True

    return blocked
