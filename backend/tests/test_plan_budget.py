"""
Parallel dispatch and budget: the independent ready frontier fills the free
concurrency slots, and a shared request budget is divided evenly among the
concurrent lines so one line cannot starve the rest.
"""

from app.core.plan import Objective, Plan, Prereqs, Status, capacity


def obj(key, status=Status.PENDING, blocked_by=(), priority=0):
    return Objective(id=key, title=key.title(), status=status, priority=priority, prereqs=Prereqs(blocked_by=tuple(blocked_by)))


def test_free_slots_fill_from_the_ordered_frontier() -> None:
    plan = Plan([obj('a', priority=1), obj('b', priority=5), obj('c', priority=3)])

    cap = capacity(plan, max_active=2)

    assert cap.active == 0 and cap.slots == 2
    assert cap.dispatchable == ['b', 'c']  # priority order, capped at the free slots
    assert cap.lanes == 2


def test_active_work_consumes_slots() -> None:
    plan = Plan([obj('a', status=Status.ACTIVE), obj('b'), obj('c')])

    cap = capacity(plan, max_active=2)

    assert cap.active == 1 and cap.slots == 1
    assert cap.dispatchable == ['b']  # one slot left
    assert cap.lanes == 2  # the active one plus the one about to start


def test_a_full_ceiling_dispatches_nothing() -> None:
    plan = Plan([obj('a', status=Status.ACTIVE), obj('b', status=Status.ACTIVE), obj('c')])

    cap = capacity(plan, max_active=2)

    assert cap.slots == 0 and cap.dispatchable == []


def test_the_request_budget_is_shared_evenly_across_lanes() -> None:
    plan = Plan([obj('a', status=Status.ACTIVE), obj('b'), obj('c')])

    cap = capacity(plan, max_active=3, request_budget=90)

    # Three lanes (one active, two dispatchable): 90 // 3 == 30 each.
    assert cap.lanes == 3
    assert cap.per_objective_requests == 30


def test_no_lanes_means_no_share() -> None:
    plan = Plan([obj('a', status=Status.COMPLETED)])

    cap = capacity(plan, max_active=3, request_budget=90)

    assert cap.lanes == 0 and cap.per_objective_requests is None
