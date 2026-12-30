"""
Tests for the M12 post-exploitation action-class gate (app.core.plan.actions):
the plan-lane half of "the gate scales with the reach". These exercise the pure
policy — classification by phase and the clearance decision — including the
safety invariant that a standing grant never clears a destructive action.
"""

from app.core.plan.actions import (
    ACTION_CLASSES,
    BY_TACTIC,
    Tier,
    clearance,
    for_phase,
    plan_authority,
    requires_human,
)
from app.core.plan.graph import Objective, Plan
from app.core.plan.killchain import TITLES


def test_every_action_class_names_a_real_tactic_and_keys_are_unique() -> None:
    keys = [a.key for a in ACTION_CLASSES]
    assert len(keys) == len(set(keys))                      # no duplicate keys
    for action in ACTION_CLASSES:
        assert action.tactic in TITLES                      # a canonical MITRE tactic
    # Destructive classes are exactly the ones that must wait for a human.
    for action in ACTION_CLASSES:
        if action.destructive:
            assert action.tier is Tier.HUMAN_APPROVAL


def test_read_only_phases_run_autonomously() -> None:
    for phase in ('reconnaissance', 'recon', 'discovery', 'enumeration'):
        c = clearance(phase)
        assert c.allowed and c.code == 'autonomous' and c.tier is Tier.AUTONOMOUS


def test_a_phase_that_names_no_class_is_ordinary_autonomous_work() -> None:
    c = clearance('write up the report')
    assert c.allowed and c.action is None and c.code == 'autonomous'
    c_none = clearance(None)
    assert c_none.allowed and c_none.action is None


def test_an_operator_granted_class_runs_only_when_granted() -> None:
    # A foothold (initial access) must be granted for the engagement first.
    blocked = clearance('initial-access')
    assert not blocked.allowed and blocked.code == 'not_granted' and blocked.tier is Tier.OPERATOR_GRANTED

    ok = clearance('initial-access', granted=['initial-access'])
    assert ok.allowed and ok.code == 'granted'

    # Synonyms resolve to the same class: 'foothold' and 'c2'.
    assert clearance('foothold', granted=['initial-access']).allowed
    assert not clearance('c2').allowed
    assert clearance('c2', granted=['command-and-control']).allowed


def test_a_grant_for_one_class_does_not_clear_another() -> None:
    # Granting lateral movement does not let a privilege-escalation objective run.
    c = clearance('privilege-escalation', granted=['lateral-movement'])
    assert not c.allowed and c.code == 'not_granted'


def test_a_destructive_class_waits_for_a_human_even_when_granted() -> None:
    # The core safety invariant: a standing grant NEVER clears a destructive /
    # state-changing action. Persistence, exfiltration and impact each need an
    # explicit per-action human approval, grant or no grant.
    for phase in ('persistence', 'exfiltration', 'impact'):
        granted_everything = [a.key for a in ACTION_CLASSES]
        refused = clearance(phase, granted=granted_everything)
        assert not refused.allowed
        assert refused.code == 'needs_human_approval'
        assert refused.tier is Tier.HUMAN_APPROVAL

        approved = clearance(phase, approved=True)
        assert approved.allowed and approved.code == 'approved'


def test_requires_human_flags_the_destructive_classes_only() -> None:
    assert requires_human('persistence')
    assert requires_human('exfil')          # synonym for exfiltration
    assert requires_human('impact')
    assert not requires_human('initial-access')
    assert not requires_human('reconnaissance')
    assert not requires_human('unmapped phase')


def test_for_phase_maps_synonyms_and_canonical_names() -> None:
    assert for_phase('pivot') is BY_TACTIC['lateral-movement']
    assert for_phase('command and control') is BY_TACTIC['command-and-control']
    assert for_phase(None) is None


def _plan(*phases: str) -> Plan:
    return Plan([Objective(id=f'o{i}', title=f'o{i}', phase=phase) for i, phase in enumerate(phases)])


def test_plan_authority_counts_cleared_grant_and_approval_per_tactic() -> None:
    # recon (autonomous), two footholds (operator-granted), one exfiltration (destructive).
    plan = _plan('reconnaissance', 'initial-access', 'initial-access', 'exfiltration')

    standing = {t.tactic: t for t in plan_authority(plan, granted=['initial-access'])}

    assert standing['reconnaissance'].tier is Tier.AUTONOMOUS
    assert standing['reconnaissance'].cleared == 1

    foothold = standing['initial-access']
    assert foothold.tier is Tier.OPERATOR_GRANTED
    assert (foothold.total, foothold.cleared, foothold.needs_grant) == (2, 2, 0)   # both cleared by the grant

    exfil = standing['exfiltration']
    assert exfil.tier is Tier.HUMAN_APPROVAL
    assert (exfil.total, exfil.cleared, exfil.needs_approval) == (1, 0, 1)          # destructive: not cleared by a grant


def test_plan_authority_without_grants_shows_the_blocked_reach() -> None:
    plan = _plan('initial-access', 'impact')

    standing = {t.tactic: t for t in plan_authority(plan)}

    assert standing['initial-access'].needs_grant == 1 and standing['initial-access'].cleared == 0
    assert standing['impact'].needs_approval == 1


def test_plan_authority_is_in_kill_chain_order_and_skips_untouched_and_untagged() -> None:
    plan = _plan('exfiltration', 'reconnaissance', 'write up the notes')   # out of order + an untagged phase

    order = [t.tactic for t in plan_authority(plan)]

    assert order == ['reconnaissance', 'exfiltration']                     # kill-chain order; untagged omitted
