"""
Progress and the finish gate: a pure read of a plan reports counts, the
ready frontier, and the single state word an operator acts on — empty, won,
done, active, ready or stuck — plus what each remaining objective waits on.
"""

from app.core.plan import Objective, Outcome, Plan, Prereqs, Status, assess


def obj(key, status=Status.PENDING, outcome=None, blocked_by=(), required=(), severity=None, phase=None):
    return Objective(
        id=key, title=key.title(), status=status, outcome=outcome, severity=severity, phase=phase,
        prereqs=Prereqs(blocked_by=tuple(blocked_by), required_fact_ids=tuple(required)),
    )


def test_an_empty_plan_is_empty() -> None:
    assert assess(Plan([])).state == 'empty'


def test_a_fresh_plan_is_ready_with_its_frontier() -> None:
    progress = assess(Plan([obj('a'), obj('b', blocked_by=('a',))]))

    assert progress.state == 'ready'
    assert progress.ready == ['a']
    assert progress.total == 2 and progress.pending == 2
    assert not progress.done and not progress.won and not progress.stuck


def test_work_in_flight_is_active() -> None:
    assert assess(Plan([obj('a', status=Status.ACTIVE)])).state == 'active'


def test_all_final_with_a_proof_is_won() -> None:
    progress = assess(Plan([obj('a', status=Status.COMPLETED, outcome=Outcome.FINDING)]))

    assert progress.state == 'won'
    assert progress.done and progress.won
    assert progress.proven == 1


def test_all_final_without_a_proof_is_done() -> None:
    progress = assess(Plan([obj('a', status=Status.COMPLETED, outcome=Outcome.NO_FINDING)]))

    assert progress.state == 'done'
    assert progress.done and not progress.won


def test_a_blocked_objective_with_no_way_forward_is_stuck() -> None:
    # 'b' needs a fact no completed objective produces, and nothing is ready or active.
    plan = Plan([
        obj('a', status=Status.CANCELLED),
        obj('b', status=Status.BLOCKED, required=('creds',)),
    ])

    progress = assess(plan)

    assert progress.state == 'stuck'
    assert progress.stuck and not progress.done
    assert [blocker.objective for blocker in progress.blockers] == ['b']
    assert 'creds' in progress.blockers[0].reason


def test_the_gate_carries_the_engagement_severity() -> None:
    plan = Plan([
        obj('a', status=Status.COMPLETED, outcome=Outcome.FINDING, severity='low'),
        obj('b', status=Status.COMPLETED, outcome=Outcome.FINDING, severity='high'),
    ])

    assert assess(plan).severity == 'high'


def test_severity_is_none_when_nothing_proven_is_graded() -> None:
    assert assess(Plan([obj('a', status=Status.COMPLETED, outcome=Outcome.NO_FINDING)])).severity is None


def test_blockers_name_what_a_pending_objective_waits_on() -> None:
    progress = assess(Plan([obj('a', status=Status.ACTIVE), obj('b', blocked_by=('a',))]))

    blockers = {blocker.objective: blocker.reason for blocker in progress.blockers}
    assert 'a' in blockers['b']


def test_a_blocked_objective_surfaces_its_reason() -> None:
    # An objective the dispatcher blocked (no input, or an executor error) has
    # its prerequisites met but carries its own reason; assess must surface it
    # and keep the plan from reading done.
    plan = Plan([Objective(id='a', title='A', status=Status.BLOCKED, blocked_reason='executor: no target captured')])
    progress = assess(plan)

    assert progress.state == 'stuck'
    assert progress.blocked == 1
    assert not progress.done
    assert progress.blockers and progress.blockers[0].objective == 'a'
    assert 'no target' in progress.blockers[0].reason
