"""
Kill-chain coverage: an objective's free-text phase maps to a MITRE ATT&CK
tactic (by key, title or common shorthand), and the plan's coverage reports
each tactic in kill-chain order as proven, attempted, planned or absent,
with a final bucket for phases that name no tactic.
"""

import pytest

from app.core.plan import Objective, Outcome, Plan, Status, coverage, normalize


def obj(key: str, phase: str = None, status: Status = Status.PENDING, outcome: Outcome = None) -> Objective:
    return Objective(id=key, title=key.title(), phase=phase, status=status, outcome=outcome)


@pytest.mark.parametrize('phase, tactic', [
    ('reconnaissance', 'reconnaissance'),
    ('Reconnaissance', 'reconnaissance'),
    ('recon', 'reconnaissance'),
    ('privesc', 'privilege-escalation'),
    ('privilege escalation', 'privilege-escalation'),
    ('c2', 'command-and-control'),
    ('exfil', 'exfiltration'),
    ('foothold', 'initial-access'),
    ('lateral_movement', 'lateral-movement'),
    ('nonsense', None),
    (None, None),
])
def test_phase_maps_to_a_tactic(phase, tactic) -> None:
    assert normalize(phase) == tactic


def test_coverage_is_the_tactics_in_kill_chain_order() -> None:
    tactics, _untagged = coverage(Plan([obj('a', phase='recon')]))

    assert [tactic.tactic for tactic in tactics][:3] == ['reconnaissance', 'resource-development', 'initial-access']
    assert len(tactics) == 14


def test_each_tactic_reports_its_standing() -> None:
    plan = Plan([
        obj('r', phase='recon', status=Status.COMPLETED, outcome=Outcome.FINDING),
        obj('a', phase='initial-access', status=Status.ACTIVE),
        obj('d', phase='discovery'),  # pending only
    ])

    tactics = {tactic.tactic: tactic for tactic in coverage(plan)[0]}

    assert tactics['reconnaissance'].status == 'proven'
    assert tactics['initial-access'].status == 'attempted'
    assert tactics['discovery'].status == 'planned'
    assert tactics['lateral-movement'].status == 'absent'
    assert tactics['reconnaissance'].proven == 1


def test_phases_that_name_no_tactic_go_to_the_untagged_bucket() -> None:
    plan = Plan([obj('x', phase='whatever'), obj('y')])

    _tactics, untagged = coverage(plan)

    assert untagged.total == 2
    assert set(untagged.objectives) == {'x', 'y'}
