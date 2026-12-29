"""
The automated dispatcher: the control loop drives a plan to completion by
itself, dispatching the ready frontier, folding each executor result back in
so a produced fact unblocks the next objective, re-checking the engagement
gate before every dispatch, and stopping when the plan is done, won or stuck.

The end-to-end test is the M11 exit gate in miniature: commit a chained plan,
let the dispatcher run it against a stand-in executor, and read the composed
attack path with per-link evidence — a chain where one finding's output
enables the next.
"""

from app.core.plan import (
    Objective,
    Outcome,
    Plan,
    Prereqs,
    Status,
    StepResult,
    attack_paths,
    composite_severity,
    drive,
)


def obj(key, phase=None, blocked_by=(), required=(), produces=(), priority=0):
    return Objective(
        id=key, title=key.title(), phase=phase, priority=priority,
        produces_fact_ids=tuple(produces),
        prereqs=Prereqs(blocked_by=tuple(blocked_by), required_fact_ids=tuple(required)),
    )


def test_the_dispatcher_drives_a_chain_to_a_composed_attack_path() -> None:
    # SQL injection -> extracted credentials -> authenticated IDOR.
    plan = Plan([
        obj('sqli', phase='execution', produces=('creds',)),
        obj('idor', phase='privilege-escalation', required=('creds',)),
    ])

    # A stand-in executor: it proves each objective and hands back the fact it produced.
    def execute(objective, inputs):
        if objective.id == 'sqli':
            return StepResult(outcome=Outcome.FINDING, severity='high', evidence_path='/workspace/sqli.json', facts=(('creds', '/workspace/creds.json'),))

        # idor starts with the won state carried from sqli.
        assert inputs == {'creds': '/workspace/creds.json'}
        return StepResult(outcome=Outcome.FINDING, severity='high', evidence_path='/workspace/idor.json')

    result = drive(plan, execute)

    assert result.dispatched == ['sqli', 'idor']  # idor only after creds was produced
    assert result.progress.state == 'won'
    assert result.progress.severity == 'high'  # worst link; two tactics, so no cross-tactic bump

    chain = attack_paths(plan)[0]
    assert [link.objective for link in chain] == ['sqli', 'idor']
    assert chain[1].evidence_path == '/workspace/idor.json'
    assert composite_severity(chain) == 'high'


def test_the_dispatcher_runs_independent_work_in_parallel() -> None:
    plan = Plan([obj('a', priority=2), obj('b', priority=1)])

    def execute(objective, inputs):
        return StepResult(outcome=Outcome.NO_FINDING)

    result = drive(plan, execute, max_active=2)

    assert set(result.dispatched) == {'a', 'b'}
    assert result.ticks == 2  # one dispatch round for both, plus the tick that sees nothing left
    assert result.progress.state == 'done'

    # With a ceiling of one, the same independent pair takes two dispatch rounds.
    serial = drive(Plan([obj('a', priority=2), obj('b', priority=1)]), execute, max_active=1)
    assert serial.ticks == 3  # a, then b, then the terminating tick


def test_the_gate_halts_the_dispatcher() -> None:
    plan = Plan([obj('a'), obj('b', blocked_by=('a',))])
    calls = {'n': 0}

    def execute(objective, inputs):
        return StepResult(outcome=Outcome.NO_FINDING)

    # Emergency stop is on from the start: nothing is dispatched.
    result = drive(plan, execute, stopped=lambda: True)

    assert result.stopped and result.dispatched == []


def test_the_dispatcher_ends_stuck_when_a_needed_fact_never_comes() -> None:
    plan = Plan([
        obj('a'),
        obj('b', required=('creds',)),  # no objective produces creds
    ])

    def execute(objective, inputs):
        return StepResult(outcome=Outcome.NO_FINDING)

    result = drive(plan, execute)

    assert result.dispatched == ['a']  # b never becomes ready
    assert result.progress.state == 'stuck'
    assert [b.objective for b in result.progress.blockers] == ['b']
