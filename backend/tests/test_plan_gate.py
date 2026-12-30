"""
Tests for wiring the M12 engagement gate into the drive loops: drive,
drive_async and the production driver's operate() each consult an injected
gate before dispatching an objective, blocking an action class the engagement
did not grant (or a destructive step with no human approval) instead of running
it. With no gate, every ready objective dispatches as before.
"""

import asyncio
from typing import Dict, List

from app.core.plan.actions import gate as build_gate
from app.core.plan.dispatcher import StepResult, drive, drive_async, threaded
from app.core.plan.driver import operate
from app.core.plan.executors import AgentBrief
from app.core.plan.graph import Objective, Outcome, Plan, Status


def obj(oid: str, phase: str) -> Objective:
    return Objective(id=oid, title=oid, phase=phase)


def recording_executor(seen: List[str]):
    def execute(objective: Objective, inputs: Dict[str, str]) -> StepResult:
        seen.append(objective.id)
        return StepResult(outcome=Outcome.NO_FINDING)
    return execute


# --- drive (synchronous) ---------------------------------------------------

def test_drive_blocks_an_ungranted_class_and_runs_a_granted_one() -> None:
    plan = Plan([obj('recon', 'reconnaissance'), obj('shell', 'initial-access')])
    seen: List[str] = []
    gate = build_gate(granted=['initial-access'])        # foothold granted; recon is autonomous anyway

    result = drive(plan, recording_executor(seen), max_active=2, gate=gate)

    by_id = {o.id: o for o in plan.objectives}
    assert set(seen) == {'recon', 'shell'}               # both ran: recon autonomous, shell granted
    assert by_id['shell'].outcome == Outcome.NO_FINDING
    assert result.stopped is False


def test_drive_blocks_a_foothold_that_was_not_granted() -> None:
    plan = Plan([obj('shell', 'initial-access')])
    seen: List[str] = []
    gate = build_gate()                                  # nothing granted

    drive(plan, recording_executor(seen), max_active=1, gate=gate)

    o = plan.objectives[0]
    assert seen == []                                    # the executor never ran
    assert o.status == Status.BLOCKED and o.outcome is None
    assert 'not granted' in (o.blocked_reason or '')


def test_drive_blocks_a_destructive_step_until_a_human_approves_it() -> None:
    # Exfiltration is destructive: a standing grant does not clear it, only a
    # per-objective approval does.
    granted_all = Plan([obj('exfil', 'exfiltration')])
    seen: List[str] = []
    drive(granted_all, recording_executor(seen), max_active=1, gate=build_gate(granted=['exfiltration']))
    assert seen == []
    blocked = granted_all.objectives[0]
    assert blocked.status == Status.BLOCKED
    assert 'human approval' in (blocked.blocked_reason or '')

    # Approve that specific objective and it runs.
    approved = Plan([obj('exfil', 'exfiltration')])
    seen2: List[str] = []
    drive(approved, recording_executor(seen2), max_active=1, gate=build_gate(approved=['exfil']))
    assert seen2 == ['exfil']
    assert approved.objectives[0].outcome == Outcome.NO_FINDING


def test_drive_with_no_gate_dispatches_everything() -> None:
    plan = Plan([obj('shell', 'initial-access'), obj('hop', 'lateral-movement')])
    seen: List[str] = []

    drive(plan, recording_executor(seen), max_active=2)  # no gate: backward-compatible

    assert set(seen) == {'shell', 'hop'}


# --- drive_async -----------------------------------------------------------

def test_drive_async_blocks_an_ungranted_class() -> None:
    plan = Plan([obj('recon', 'reconnaissance'), obj('hop', 'lateral-movement')])
    seen: List[str] = []
    gate = build_gate()                                  # recon autonomous, lateral not granted

    result = asyncio.run(drive_async(plan, threaded(recording_executor(seen)), max_active=2, gate=gate))

    by_id = {o.id: o for o in plan.objectives}
    assert seen == ['recon']                             # only the autonomous one ran
    assert by_id['hop'].status == Status.BLOCKED
    assert 'not granted' in (by_id['hop'].blocked_reason or '')
    assert result.stopped is False


# --- operate (production driver) -------------------------------------------

def recording_turn(seen: List[str]):
    async def turn(brief: AgentBrief):
        seen.append(brief.objective)
        return StepResult(outcome=Outcome.NO_FINDING)    # a clean no-finding needs no verify/evidence
    return turn


def test_operate_blocks_an_ungranted_class_and_never_launches_its_turn() -> None:
    plan = Plan([obj('recon', 'discovery'), obj('c2', 'command-and-control')])
    seen: List[str] = []
    gate = build_gate()                                  # c2 not granted

    out = asyncio.run(operate(plan, recording_turn(seen), max_active=2, gate=gate))

    by_id = {o.id: o for o in plan.objectives}
    assert seen == ['recon']                             # the C2 turn was never launched
    assert 'c2' not in out.dispatched
    assert by_id['c2'].status == Status.BLOCKED
    assert 'not granted' in (by_id['c2'].blocked_reason or '')
    assert by_id['recon'].outcome == Outcome.NO_FINDING


def test_operate_runs_a_granted_class() -> None:
    plan = Plan([obj('c2', 'command-and-control')])
    seen: List[str] = []

    out = asyncio.run(operate(plan, recording_turn(seen), max_active=1, gate=build_gate(granted=['command-and-control'])))

    assert seen == ['c2'] and 'c2' in out.dispatched
    assert plan.objectives[0].outcome == Outcome.NO_FINDING
