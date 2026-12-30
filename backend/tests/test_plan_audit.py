"""
Tests for the M12 post-exploitation audit record (app.core.plan.audit): records
are built from an objective and its clearance, sealed with the framework's own
audit chain, and any tampering breaks verification.
"""

from dataclasses import replace
from datetime import datetime, timezone

from app.core.plan.actions import Tier, clearance
from app.core.plan.audit import GENESIS, action_record, digest, seal, verify
from app.core.plan.graph import Objective, Outcome, Status


NOW = datetime(2026, 12, 30, 9, 0, 0, tzinfo=timezone.utc)


def obj(oid: str, phase: str, outcome: Outcome | None = None) -> Objective:
    return Objective(id=oid, title=oid, phase=phase, status=Status.COMPLETED, outcome=outcome)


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
