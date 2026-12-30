"""
Tests for the M12 post-exploitation audit record (app.core.plan.audit): records
are built from an objective and its clearance, sealed with the framework's own
audit chain, and any tampering breaks verification.
"""

from dataclasses import replace
from datetime import datetime, timezone

from app.core.plan.actions import Tier, clearance
from app.core.plan.audit import (
    GENESIS,
    action_record,
    digest,
    post_exploitation_objectives,
    seal,
    sealed_trail,
    trail,
    verify,
)
from app.core.plan.graph import Objective, Outcome, Plan, Status


NOW = datetime(2026, 12, 30, 9, 0, 0, tzinfo=timezone.utc)


def obj(oid: str, phase: str, outcome: Outcome | None = None, status: Status = Status.COMPLETED) -> Objective:
    return Objective(id=oid, title=oid, phase=phase, status=status, outcome=outcome)


def test_a_granted_action_records_its_class_tier_and_evidence() -> None:
    o = obj('foothold-1', 'initial-access', Outcome.OBJECTIVE_MET)
    c = clearance('initial-access', granted=['initial-access'])
    rec = action_record(o, c, actor='run-42', created_at=NOW, record_id='r1',
                         evidence_path='/ws/foothold-1.json', evidence_digest='abc123')

    assert rec.operation == 'post-exploitation'
    assert rec.resource == 'foothold-1'
    assert rec.action == 'initial-access'
    assert rec.outcome == 'objective-met/granted'
    assert rec.error_code is None
    assert 'tier:operator-granted' in rec.object_refs
    assert 'tactic:initial-access' in rec.object_refs
    assert 'destructive:false' in rec.object_refs
    assert 'evidence:/ws/foothold-1.json' in rec.object_refs
    assert 'digest:abc123' in rec.object_refs


def test_a_blocked_action_records_the_refusal_as_the_error_code() -> None:
    o = obj('exfil-1', 'exfiltration')
    c = clearance('exfiltration')                      # destructive, not approved -> refused
    assert not c.allowed and c.tier is Tier.HUMAN_APPROVAL
    rec = action_record(o, c, actor='run-42', created_at=NOW, record_id='r2')

    assert rec.outcome == 'blocked/needs_human_approval'
    assert rec.error_code == 'needs_human_approval'
    assert 'destructive:true' in rec.object_refs


def test_a_sealed_block_verifies_and_tampering_breaks_it() -> None:
    records = [
        action_record(obj('a', 'reconnaissance', Outcome.FINDING), clearance('reconnaissance'),
                      actor='run-1', created_at=NOW, record_id='r1', evidence_path='/ws/a.json'),
        action_record(obj('b', 'initial-access', Outcome.OBJECTIVE_MET), clearance('initial-access', granted=['initial-access']),
                      actor='run-1', created_at=NOW, record_id='r2', evidence_path='/ws/b.json'),
    ]
    sealed = seal(records)                              # first block anchors to GENESIS

    assert sealed.prev_hash == GENESIS
    assert verify(records, sealed)

    # Changing a recorded outcome breaks the seal.
    tampered = list(records)
    tampered[1] = replace(tampered[1], outcome='objective-met/approved')
    assert not verify(tampered, sealed)

    # Dropping a record breaks it too.
    assert not verify(records[:1], sealed)

    # Re-ordering breaks it (block hash is order-sensitive).
    assert not verify(list(reversed(records)), sealed)


def test_blocks_chain_so_an_engagement_is_reconstructable() -> None:
    first = [action_record(obj('a', 'initial-access', Outcome.OBJECTIVE_MET),
                           clearance('initial-access', granted=['initial-access']),
                           actor='run-1', created_at=NOW, record_id='r1')]
    seal1 = seal(first)

    second = [action_record(obj('b', 'lateral-movement', Outcome.OBJECTIVE_MET),
                            clearance('lateral-movement', granted=['lateral-movement']),
                            actor='run-1', created_at=NOW, record_id='r2')]
    seal2 = seal(second, prev_hash=seal1.chain_hash)    # anchor the next block to the first head

    assert verify(first, seal1) and verify(second, seal2)
    assert seal2.prev_hash == seal1.chain_hash
    # The chain head depends on the anchor: the same block sealed against GENESIS
    # has a different chain head than the same block anchored to the first seal,
    # so the order of blocks is itself part of what the chain proves.
    assert seal(second).prev_hash == GENESIS
    assert seal(second).chain_hash != seal2.chain_hash


def test_the_evidence_reference_is_inside_the_seal() -> None:
    o = obj('c', 'execution', Outcome.FINDING)
    c = clearance('execution', granted=['execution'])
    base = action_record(o, c, actor='run-1', created_at=NOW, record_id='r1',
                         evidence_path='/ws/c.json', evidence_digest='d00d')
    other = action_record(o, c, actor='run-1', created_at=NOW, record_id='r1',
                          evidence_path='/ws/c.json', evidence_digest='beef')

    # A different evidence digest yields a different record digest: the evidence
    # reference is sealed, so swapping the evidence out is detectable.
    assert digest(base) != digest(other)


# --- trail: reconstructing a run's post-exploitation records ----------------

def _driven_plan() -> Plan:
    # A plan carried past proof: recon + discovery (autonomous, not post-
    # exploitation), a foothold and a lateral hop that ran, an exfiltration the
    # gate blocked, and a C2 objective that never ran (still pending).
    return Plan([
        obj('recon', 'reconnaissance', Outcome.FINDING),
        obj('enum', 'discovery', Outcome.NO_FINDING),
        obj('foothold', 'initial-access', Outcome.OBJECTIVE_MET),
        obj('hop', 'lateral-movement', Outcome.OBJECTIVE_MET),
        obj('exfil', 'exfiltration', status=Status.BLOCKED),
        obj('c2', 'command-and-control', status=Status.PENDING),
    ])


def test_post_exploitation_objectives_is_by_class_and_keeps_not_run_ones() -> None:
    # Class-based and status-independent: recon/enum (autonomous) are out, but
    # the never-run c2 is in — trail is what narrows to what actually ran.
    picked = [o.id for o in post_exploitation_objectives(_driven_plan())]

    assert picked == ['foothold', 'hop', 'exfil', 'c2']


def test_trail_accounts_only_for_objectives_the_run_acted_on() -> None:
    recs = trail(_driven_plan(), actor='run-7', at=NOW, granted=['initial-access', 'lateral-movement'])

    # c2 never ran, so it is not an action in the trail; recon/enum are autonomous.
    assert [r.resource for r in recs] == ['foothold', 'hop', 'exfil']
    assert [r.id for r in recs] == ['0000:foothold', '0001:hop', '0002:exfil']   # order-prefixed ids

    by_res = {r.resource: r for r in recs}
    assert by_res['foothold'].outcome == 'objective-met/granted'                 # granted class ran
    assert by_res['hop'].outcome == 'objective-met/granted'
    # exfiltration is destructive and was not approved: recorded as blocked.
    assert by_res['exfil'].outcome == 'blocked/needs_human_approval'
    assert by_res['exfil'].error_code == 'needs_human_approval'


def test_trail_marks_records_reconstructed_and_carries_the_real_state() -> None:
    recs = trail(_driven_plan(), actor='run-7', at=NOW, granted=['initial-access', 'lateral-movement'])
    by_res = {r.resource: r for r in recs}

    # Every reconstructed record says so, and carries the objective's real
    # terminal state beside the re-derived clearance.
    assert all('reconstructed:true' in r.object_refs for r in recs)
    assert 'state:completed' in by_res['foothold'].object_refs
    assert 'state:blocked' in by_res['exfil'].object_refs


def test_trail_folds_in_evidence_digests_by_objective_id() -> None:
    recs = trail(_driven_plan(), actor='run-7', at=NOW, granted=['initial-access'],
                 evidence_digests={'foothold': 'sha-foothold'})

    foothold = next(r for r in recs if r.resource == 'foothold')
    assert 'digest:sha-foothold' in foothold.object_refs


def test_sealed_trail_verifies_and_detects_a_dropped_action() -> None:
    plan = _driven_plan()
    records, sealed = sealed_trail(plan, actor='run-7', at=NOW, granted=['initial-access', 'lateral-movement'])

    assert sealed.prev_hash == GENESIS
    assert verify(records, sealed)
    assert not verify(records[:-1], sealed)                 # hiding the exfil attempt breaks the seal

    # Reconstructing the trail under different grants than the sealed run used
    # changes an operator-granted record's outcome (the lateral hop goes from
    # cleared to blocked), so it no longer matches the seal: the grants a run
    # acted under are themselves pinned by the seal.
    forged = trail(plan, actor='run-7', at=NOW, granted=['initial-access'])
    assert forged[1].outcome == 'blocked/not_granted'       # 'hop' now reads as not granted
    assert not verify(forged, sealed)
