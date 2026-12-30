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

import asyncio

import pytest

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
    drive_async,
    pooled,
    threaded,
)

import os
import threading
import time

from concurrent.futures import ProcessPoolExecutor


def _pid_executor(objective, inputs):
    # A module-level (picklable) executor so a process pool can run it. It
    # returns its own process id as the evidence, to prove it ran off-process.
    return StepResult(outcome=Outcome.FINDING, evidence_path=str(os.getpid()), severity='medium')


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


@pytest.mark.asyncio
async def test_the_concurrent_dispatcher_overlaps_independent_work() -> None:
    plan = Plan([obj('a'), obj('b'), obj('c'), obj('d')])  # all independent
    live = {'now': 0, 'peak': 0}

    async def execute(objective, inputs):
        live['now'] += 1
        live['peak'] = max(live['peak'], live['now'])
        await asyncio.sleep(0.02)  # hold the slot so others overlap
        live['now'] -= 1
        return StepResult(outcome=Outcome.NO_FINDING)

    result = await drive_async(plan, execute, max_active=3)

    assert set(result.dispatched) == {'a', 'b', 'c', 'd'}
    assert result.progress.state == 'done'
    assert live['peak'] == 3  # the ceiling was actually saturated, not run one-at-a-time


@pytest.mark.asyncio
async def test_the_concurrent_dispatcher_respects_the_chain_and_frees_slots() -> None:
    # a -> (b needs f) ; c independent. b may only start once a produces f.
    plan = Plan([
        obj('a', produces=('f',)),
        obj('b', required=('f',)),
        obj('c'),
    ])
    order = []

    async def execute(objective, inputs):
        order.append(objective.id)
        await asyncio.sleep(0.01)
        if objective.id == 'a':
            return StepResult(outcome=Outcome.FINDING, evidence_path='/workspace/a.json', facts=(('f', '/workspace/f.json'),))
        return StepResult(outcome=Outcome.NO_FINDING)

    result = await drive_async(plan, execute, max_active=2)

    assert set(result.dispatched) == {'a', 'b', 'c'}
    assert order.index('b') > order.index('a')  # b waited for a's fact
    assert result.progress.done


@pytest.mark.asyncio
async def test_threaded_lets_blocking_executors_overlap() -> None:
    # Four independent objectives, each run by a BLOCKING (synchronous)
    # executor that holds for a moment. Wrapped with threaded(), drive_async
    # runs them in worker threads, so up to the ceiling actually overlap
    # instead of serializing on the event loop.
    plan = Plan([obj('a'), obj('b'), obj('c'), obj('d')])
    live = {'now': 0, 'peak': 0}
    lock = threading.Lock()

    def blocking(objective, inputs):
        with lock:
            live['now'] += 1
            live['peak'] = max(live['peak'], live['now'])
        time.sleep(0.05)  # a blocking call, not an await
        with lock:
            live['now'] -= 1
        return StepResult(outcome=Outcome.NO_FINDING)

    result = await drive_async(plan, threaded(blocking), max_active=3)

    assert set(result.dispatched) == {'a', 'b', 'c', 'd'}
    assert result.progress.state == 'done'
    assert live['peak'] == 3  # blocking work really overlapped, held to the ceiling


@pytest.mark.asyncio
async def test_pooled_runs_a_cpu_executor_in_separate_processes() -> None:
    # pooled() offloads to a caller-owned ProcessPoolExecutor, so CPU-bound
    # work runs in worker processes (not the parent) with real parallelism.
    plan = Plan([obj('a'), obj('b')])

    with ProcessPoolExecutor(max_workers=2) as pool:
        result = await drive_async(plan, pooled(_pid_executor, pool), max_active=2)

    assert set(result.dispatched) == {'a', 'b'}
    assert result.progress.state == 'won'
    # Each objective was decided in a worker process, not the event-loop process.
    worker_pids = {int(o.evidence_path) for o in plan.objectives}
    assert worker_pids and all(pid != os.getpid() for pid in worker_pids)


@pytest.mark.asyncio
async def test_drive_async_blocks_a_failing_executor_and_still_observes_the_rest() -> None:
    # One objective's executor raises; it must be blocked with the reason while
    # the others in flight are still observed and completed — the failure must
    # not abandon the run or leave the objective active.
    plan = Plan([obj('ok1'), obj('boom'), obj('ok2')])

    async def execute(objective, inputs):
        if objective.id == 'boom':
            raise RuntimeError('tool crashed')
        return StepResult(outcome=Outcome.NO_FINDING)

    result = await drive_async(plan, execute, max_active=3)

    by_id = {o.id: o for o in plan.objectives}
    assert by_id['boom'].status.value == 'blocked'
    assert 'tool crashed' in (by_id['boom'].blocked_reason or '')
    assert by_id['ok1'].status.value == 'completed'
    assert by_id['ok2'].status.value == 'completed'
    assert set(result.dispatched) == {'ok1', 'boom', 'ok2'}
    assert result.progress.blocked == 1


@pytest.mark.asyncio
@pytest.mark.parametrize('bad', [StepResult(outcome=Outcome.FINDING), 'not a result'])
async def test_a_bad_result_blocks_its_objective_not_the_run(bad) -> None:
    def execute(objective, inputs):
        return bad if objective.id == 'a' else StepResult(outcome=Outcome.NO_FINDING)

    one, many = Plan([obj('a'), obj('b')]), Plan([obj('a'), obj('b')])
    drive(one, execute)
    await drive_async(many, threaded(execute), max_active=2)

    for plan in (one, many):
        assert [o.status for o in plan.objectives] == [Status.BLOCKED, Status.COMPLETED]


@pytest.mark.asyncio
async def test_a_cancelled_drive_leaves_nothing_running() -> None:
    ended = []

    async def execute(objective, inputs):
        try:
            await asyncio.sleep(5)
        finally:
            await asyncio.sleep(0)
            ended.append(objective.id)

    plan = Plan([obj('a'), obj('b')])
    run = asyncio.ensure_future(drive_async(plan, execute, max_active=2))
    await asyncio.sleep(0.01)
    run.cancel()

    with pytest.raises(asyncio.CancelledError):
        await run

    assert sorted(ended) == ['a', 'b']
    assert [o.status for o in plan.objectives] == [Status.BLOCKED] * 2


@pytest.mark.asyncio
async def test_one_cancelled_executor_and_a_stop_while_filling() -> None:
    async def execute(objective, inputs):
        if objective.id == 'a':
            raise asyncio.CancelledError

        return StepResult(outcome=Outcome.NO_FINDING)

    plan = Plan([obj('a'), obj('b')])
    await drive_async(plan, execute)
    assert [o.status for o in plan.objectives] == [Status.BLOCKED, Status.COMPLETED]

    # The stop is read before every launch, not once for the whole batch.
    checks = iter([False, False])
    plan = Plan([obj('a'), obj('b'), obj('c')])
    result = await drive_async(plan, execute, max_active=3, stopped=lambda: next(checks, True))

    assert result.stopped is True and result.dispatched == ['a']
