"""
The production driver behind the agent executor: it drives a plan with a real,
cancellable agent turn under three rules the bare dispatcher does not enforce —
an emergency stop cancels the turn in flight (it is not waited out), a claimed
finding stays unconfirmed until Phantom re-verifies it (and never without a real
evidence file), and a step or token budget blocks the work it stops us reaching.

Each rule gets a test, against stand-in turns and verifiers, so the loop's
control flow is proven without a model or a scanner.
"""

import asyncio
import json

from pathlib import Path

import pytest

from app.core.exceptions import InvalidValueError
from app.core.plan import (
    Budget,
    Objective,
    Outcome,
    Plan,
    Prereqs,
    Status,
    StepResult,
    operate,
)


def obj(key, phase=None, blocked_by=(), required=(), produces=(), priority=0):
    return Objective(
        id=key, title=key.title(), phase=phase, priority=priority,
        produces_fact_ids=tuple(produces),
        prereqs=Prereqs(blocked_by=tuple(blocked_by), required_fact_ids=tuple(required)),
    )


@pytest.mark.asyncio
async def test_a_re_verified_finding_is_confirmed_and_completed(tmp_path) -> None:
    # A turn proves a finding, names a real evidence file, and Phantom's
    # re-check confirms it: the objective completes and is counted confirmed.
    evidence = tmp_path / 'sqli.json'
    evidence.write_text('{"engine": "postgres"}', encoding='utf-8')

    plan = Plan([obj('sqli', phase='execution')])

    async def turn(brief):
        return StepResult(outcome=Outcome.FINDING, severity='high', evidence_path=str(evidence))

    async def verify(objective, result):
        return True

    result = await operate(plan, turn, verify=verify, evidence_root=tmp_path)

    done = plan.objectives[0]
    assert done.status is Status.COMPLETED
    assert done.outcome is Outcome.FINDING
    assert done.severity == 'high'
    assert result.confirmed == ['sqli']
    assert result.unconfirmed == []


@pytest.mark.asyncio
async def test_a_finding_the_re_check_rejects_stays_unconfirmed(tmp_path) -> None:
    # The model's word is not evidence: the evidence file exists, but Phantom's
    # re-check does not confirm the finding, so it is blocked, not completed.
    evidence = tmp_path / 'xss.json'
    evidence.write_text('{}', encoding='utf-8')

    plan = Plan([obj('xss')])

    async def turn(brief):
        return StepResult(outcome=Outcome.FINDING, severity='medium', evidence_path=str(evidence))

    async def verify(objective, result):
        return False

    result = await operate(plan, turn, verify=verify, evidence_root=tmp_path)

    blocked = plan.objectives[0]
    assert blocked.status is Status.BLOCKED
    assert blocked.outcome is None  # not trusted
    assert 're-verify' in (blocked.blocked_reason or '')
    assert result.unconfirmed == ['xss']
    assert result.confirmed == []


@pytest.mark.asyncio
async def test_a_claimed_finding_with_no_evidence_file_is_rejected(tmp_path) -> None:
    # A proven outcome whose evidence file is not on disk is never confirmed,
    # and the re-check is not even reached.
    checked = {'verify': False}

    plan = Plan([obj('rce')])

    async def turn(brief):
        return StepResult(outcome=Outcome.OBJECTIVE_MET, evidence_path=str(tmp_path / 'missing.json'))

    async def verify(objective, result):
        checked['verify'] = True
        return True

    result = await operate(plan, turn, verify=verify, evidence_root=tmp_path)

    blocked = plan.objectives[0]
    assert blocked.status is Status.BLOCKED
    assert 'no evidence file' in (blocked.blocked_reason or '')
    assert result.unconfirmed == ['rce']
    assert checked['verify'] is False


@pytest.mark.asyncio
async def test_a_clean_no_finding_completes_without_re_verification() -> None:
    # A turn that checked and found nothing claims no finding, so there is
    # nothing to re-verify: it completes cleanly and the verifier is untouched.
    plan = Plan([obj('headers')])

    async def turn(brief):
        return StepResult(outcome=Outcome.NO_FINDING)

    async def verify(objective, result):
        raise AssertionError('a clean no-finding must not be re-verified')

    result = await operate(plan, turn, verify=verify)

    assert plan.objectives[0].status is Status.COMPLETED
    assert plan.objectives[0].outcome is Outcome.NO_FINDING
    assert result.confirmed == [] and result.unconfirmed == []


@pytest.mark.asyncio
async def test_an_agent_that_got_nowhere_blocks() -> None:
    # A turn that returns nothing could not make progress: the objective is
    # blocked, never recorded as a clean no-finding it did not actually test.
    plan = Plan([obj('maze')])

    async def turn(brief):
        return None

    result = await operate(plan, turn)

    blocked = plan.objectives[0]
    assert blocked.status is Status.BLOCKED
    assert 'made no progress' in (blocked.blocked_reason or '')
    assert result.progress.state == 'stuck'


@pytest.mark.asyncio
async def test_the_emergency_stop_cancels_the_running_turn() -> None:
    # Rule 1: a stop pulled while a turn is running cancels it — the turn does
    # not run to completion, and its objective is blocked as stopped.
    gate = {'stop': False}
    seen = {'cancelled': False, 'finished': False}

    plan = Plan([obj('slow')])

    async def turn(brief):
        gate['stop'] = True  # once the turn is live, the stop is pulled

        try:
            await asyncio.sleep(5)
        except asyncio.CancelledError:
            seen['cancelled'] = True
            raise

        seen['finished'] = True
        return StepResult(outcome=Outcome.NO_FINDING)

    result = await operate(plan, turn, stopped=lambda: gate['stop'], poll=0.01)

    assert seen['cancelled'] is True   # the model call was cancelled
    assert seen['finished'] is False   # and did not run to completion
    assert result.stopped is True
    blocked = plan.objectives[0]
    assert blocked.status is Status.BLOCKED
    assert 'stopped' in (blocked.blocked_reason or '')


@pytest.mark.asyncio
async def test_a_step_budget_blocks_the_work_it_stops_us_reaching() -> None:
    # Rule 3: one step of budget runs one objective; the other independent one
    # is blocked with a budget reason, not left looking untested-and-fine.
    plan = Plan([obj('a'), obj('b')])

    async def turn(brief):
        return StepResult(outcome=Outcome.NO_FINDING)

    result = await operate(plan, turn, budget=Budget(max_steps=1), max_active=1)

    assert result.budget_exhausted is True
    assert len(result.dispatched) == 1

    by_status = {o.status for o in plan.objectives}
    assert Status.COMPLETED in by_status and Status.BLOCKED in by_status

    blocked = next(o for o in plan.objectives if o.status is Status.BLOCKED)
    assert 'budget' in (blocked.blocked_reason or '')
    assert 'step budget' in (blocked.blocked_reason or '')


@pytest.mark.asyncio
async def test_a_token_budget_halts_the_run() -> None:
    # Rule 3, tokens: each turn spends 100; a 150 ceiling allows the first,
    # trips after the second, and blocks the third with a token-budget reason.
    meter = {'spent': 0}

    plan = Plan([obj('a'), obj('b'), obj('c')])

    async def turn(brief):
        meter['spent'] += 100
        return StepResult(outcome=Outcome.NO_FINDING)

    result = await operate(
        plan, turn,
        budget=Budget(max_tokens=150, spent=lambda: meter['spent']),
        max_active=1,
    )

    assert result.budget_exhausted is True
    blocked = [o for o in plan.objectives if o.status is Status.BLOCKED]
    assert len(blocked) == 1
    assert 'token budget' in (blocked[0].blocked_reason or '')


@pytest.mark.asyncio
async def test_the_loop_gates_findings_through_a_real_detector(tmp_path) -> None:
    # Rule 2 against Phantom's OWN oracle, not a stub verifier: the re-check
    # re-runs the real SQL-error engine over the evidence the turn wrote, so a
    # fabricated finding (a body with no database error) is caught and left
    # unconfirmed, while a genuine one (the database's own error text) is
    # confirmed. This is the soundness guarantee - the model cannot talk its
    # way to a finding Phantom's detector does not independently see.
    from app.core.scanners import sqli

    genuine = 'Database error: You have an error in your SQL syntax; check the manual for your MySQL server version'
    fake = 'Welcome home. Everything is fine here, nothing to see.'

    async def turn(brief):
        body = genuine if brief.objective == 'real' else fake
        evidence = tmp_path / f'{brief.objective}.json'
        evidence.write_text(json.dumps({'url': f'https://shop.test/{brief.objective}', 'body': body}), encoding='utf-8')
        return StepResult(outcome=Outcome.FINDING, severity='high', evidence_path=str(evidence))

    async def verify(objective, result):
        data = json.loads(Path(result.evidence_path).read_text(encoding='utf-8'))
        return bool(sqli.error_engine(data['body']))  # Phantom's real oracle re-derives the verdict

    plan = Plan([obj('real'), obj('fake')])
    result = await operate(plan, turn, verify=verify, evidence_root=tmp_path, max_active=2)

    by_id = {o.id: o for o in plan.objectives}
    assert by_id['real'].status is Status.COMPLETED and by_id['real'].outcome is Outcome.FINDING
    assert by_id['fake'].status is Status.BLOCKED and by_id['fake'].outcome is None
    assert result.confirmed == ['real']
    assert result.unconfirmed == ['fake']


@pytest.mark.asyncio
async def test_a_confirmed_findings_fact_unblocks_and_feeds_the_next_objective(tmp_path) -> None:
    # The production loop preserves chaining through its re-verification gate:
    # a confirmed finding records its fact, which unblocks the dependent
    # objective and is carried into its brief as won state - SQL injection ->
    # extracted credentials -> authenticated IDOR, the M11 chaining pillar.
    creds = tmp_path / 'creds.json'
    creds.write_text('{"user": "admin"}', encoding='utf-8')
    sqli_ev = tmp_path / 'sqli.json'
    sqli_ev.write_text('{}', encoding='utf-8')
    idor_ev = tmp_path / 'idor.json'
    idor_ev.write_text('{}', encoding='utf-8')

    plan = Plan([
        obj('sqli', phase='execution', produces=('creds',)),
        obj('idor', phase='privilege-escalation', required=('creds',)),
    ])

    async def turn(brief):
        if brief.objective == 'sqli':
            return StepResult(outcome=Outcome.FINDING, severity='high', evidence_path=str(sqli_ev), facts=(('creds', str(creds)),))

        # idor is only reached once creds exists, and carries it as won state.
        assert brief.won_state == {'creds': str(creds)}
        return StepResult(outcome=Outcome.FINDING, severity='high', evidence_path=str(idor_ev))

    async def verify(objective, result):
        return True

    result = await operate(plan, turn, verify=verify, evidence_root=tmp_path)

    assert result.dispatched == ['sqli', 'idor']  # idor only after creds was produced
    assert result.confirmed == ['sqli', 'idor']
    assert all(o.status is Status.COMPLETED for o in plan.objectives)


@pytest.mark.asyncio
async def test_a_run_cancelled_from_outside_ends_its_turns() -> None:
    # Nobody else holds the turns, so the run may not leave them spending tokens.
    seen = []

    plan = Plan([obj('a'), obj('b')])

    async def turn(brief):
        try:
            await asyncio.sleep(5)
        except asyncio.CancelledError:
            await asyncio.sleep(0)
            seen.append(brief.objective)
            raise

    run = asyncio.ensure_future(operate(plan, turn, max_active=2))
    await asyncio.sleep(0.01)
    run.cancel()

    with pytest.raises(asyncio.CancelledError):
        await run

    assert sorted(seen) == ['a', 'b']  # awaited, not only asked
    assert [o.blocked_reason for o in plan.objectives] == ['stopped: the run was cancelled'] * 2


@pytest.mark.asyncio
async def test_a_turn_cancelled_on_its_own_blocks_only_its_objective() -> None:
    plan = Plan([obj('a'), obj('b')])

    async def turn(brief):
        if brief.objective == 'a':
            raise asyncio.CancelledError

        return StepResult(outcome=Outcome.NO_FINDING)

    result = await operate(plan, turn)

    assert (plan.objectives[0].status, plan.objectives[0].blocked_reason) == (Status.BLOCKED, 'stopped: the turn was cancelled')
    assert plan.objectives[1].status is Status.COMPLETED
    assert result.stopped is False


@pytest.mark.asyncio
async def test_a_spent_budget_blocks_everything_that_was_ready() -> None:
    plan = Plan([obj('a'), obj('b'), obj('c'), obj('d'), obj('later', blocked_by=('b',))])

    async def turn(brief):
        return StepResult(outcome=Outcome.NO_FINDING)

    result = await operate(plan, turn, budget=Budget(max_steps=1))

    assert [o.status for o in plan.objectives[1:4]] == [Status.BLOCKED] * 3
    assert all('step budget' in o.blocked_reason for o in plan.objectives[1:4])
    assert result.progress.ready == []


def test_a_token_budget_that_cannot_be_read_is_refused() -> None:
    with pytest.raises(InvalidValueError):
        Budget(max_tokens=100)


@pytest.mark.asyncio
async def test_evidence_must_be_a_file_in_the_evidence_directory(tmp_path) -> None:
    root = tmp_path / 'evidence'
    (root / 'folder').mkdir(parents=True)
    good, outside = root / 'good.json', tmp_path / 'outside.json'
    good.write_text('{}')
    outside.write_text('{}')

    claims = {'folder': root / 'folder', 'outside': outside, 'dotted': root / '..' / 'outside.json', 'good': good}

    try:
        (root / 'link.json').symlink_to(outside)
        claims['link'] = root / 'link.json'
    except OSError:
        pass  # Windows may not let this user create links

    plan = Plan([obj(name, produces=(f'{name}-kept', f'{name}-made-up')) for name in claims] + [obj('clean', produces=('clean-kept',))])

    async def turn(brief):
        if brief.objective == 'clean':
            return StepResult(outcome=Outcome.NO_FINDING, facts=(('clean-kept', str(good)),))

        return StepResult(Outcome.FINDING, str(claims[brief.objective]), 'high', ((f'{brief.objective}-kept', str(good)), (f'{brief.objective}-made-up', str(outside))))

    async def verify(objective, result):
        return True

    result = await operate(plan, turn, verify=verify, evidence_root=root)

    assert result.confirmed == ['good']
    assert sorted(result.unconfirmed) == sorted(set(claims) - {'good'})
    assert [fact.id for fact in plan.facts] == ['good-kept']


@pytest.mark.asyncio
async def test_a_turn_finished_when_the_stop_comes_keeps_its_result() -> None:
    gate = {'stop': False}

    plan = Plan([obj('quick'), obj('slow')])

    async def turn(brief):
        if brief.objective == 'slow':
            await asyncio.sleep(5)

        gate['stop'] = True

        return StepResult(outcome=Outcome.NO_FINDING)

    def stopped() -> bool:
        return gate['stop']

    result = await operate(plan, turn, stopped=stopped, max_active=2, poll=0)

    assert result.stopped is True
    assert plan.objectives[0].outcome is Outcome.NO_FINDING
    assert plan.objectives[1].blocked_reason.startswith('stopped:')
