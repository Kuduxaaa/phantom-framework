"""
A tamper-evident audit record for every post-exploitation action
(`docs/roadmap/m12-kill-chain-post-exploitation.md` — SAFETY: "An audit record
for every post-exploitation action, sealed the same way findings are, so an
engagement is fully reconstructable after the fact").

As M12 carries an engagement past proof-of-vulnerability, every gated action the
autonomous loop takes on a held foothold — the objective it ran, the action
class it belonged to, the clearance that let it run (or the refusal that blocked
it), and the evidence it produced — must be recorded so the engagement can be
reconstructed afterwards. This module builds that record and seals a run's
records with the framework's existing audit chain
(`app.core.audit_chain`): the same SHA-256 row digest, block hash and chain hash
that seal the system audit trail, so a post-exploitation record is sealed the
same way and the same verification detects any tampering. It is pure — it
derives records and hashes and never executes, persists, or reads a file; the
service layer anchors a run's block to the live chain head and stores it.
"""

from dataclasses import dataclass
from datetime import datetime
from typing import Optional, Sequence, Tuple

from app.core import audit_chain
from app.core.plan.actions import Clearance
from app.core.plan.graph import Objective
from app.core.plan.killchain import normalize


OPERATION = 'post-exploitation'
"""The audit operation every record in this module carries."""

GENESIS = audit_chain.GENESIS
"""The anchor a chain starts from when there is no prior head — re-exported so
callers need not reach into `audit_chain`."""


@dataclass(frozen=True)
class ActionRecord:
    """
    One post-exploitation action, in the shape the audit chain seals.

    The attribute names match `app.core.audit_chain.FIELDS`, so the chain's own
    `row_digest` hashes a record unchanged — the record is sealed exactly as a
    system audit row is. Everything that matters about the action is folded into
    the sealed fields: the action class into ``action``, the result and the
    clearance outcome into ``outcome``, the refusal code (when blocked) into
    ``error_code``, and the kill-chain tactic, approval tier, destructive flag
    and evidence reference into ``object_refs`` — so none of it can be changed
    without breaking the seal.
    """

    id:          str
    created_at:  datetime
    actor:       str
    resource:    str
    action:      str
    outcome:     str
    object_refs: Tuple[str, ...]
    error_code:  Optional[str] = None
    agent_id:    Optional[str] = None
    token_id:    Optional[str] = None
    transport:   str = 'plan'
    operation:   str = OPERATION


@dataclass(frozen=True)
class Seal:
    """
    The seal over a run's block of records, anchored to a prior chain head.

    Attributes:
        prev_hash: The chain head this block builds on — `GENESIS` for the
            first block, otherwise the previous seal's `chain_hash`.
        block_hash: The SHA-256 over the block's records, in order.
        chain_hash: The new chain head: the hash of `prev_hash` and
            `block_hash`. Export it and keep it outside Phantom to prove this
            state later.
    """

    prev_hash:  str
    block_hash: str
    chain_hash: str


def action_record(
    objective:       Objective,
    clearance:       Clearance,
    *,
    actor:           str,
    created_at:      datetime,
    record_id:       str,
    evidence_path:   Optional[str] = None,
    evidence_digest: Optional[str] = None,
) -> ActionRecord:
    """
    Build the sealed record of one action the loop took for an objective.

    Args:
        objective: The objective the action ran for; its id is the resource and
            its outcome (when it has one) part of the recorded outcome.
        clearance: The gate's decision for the objective — its action class,
            tier and code. A refused clearance records the action as blocked
            with the refusal as the error code.
        actor: The run or principal the action is attributable to.
        created_at: When the action happened (timezone-aware).
        record_id: A stable id for the record, unique within the run.
        evidence_path: Where the action's evidence was written, if any.
        evidence_digest: The evidence content digest (for example an
            `app.core.evidence.digest` hash), if computed, so the reference is
            itself tamper-evident.

    Returns:
        The record, ready to seal.
    """

    action_key = clearance.action.key if clearance.action else (normalize(objective.phase) or 'proof')
    tactic     = clearance.action.tactic if clearance.action else normalize(objective.phase)

    result  = objective.outcome.value if objective.outcome else 'none'
    outcome = f'{result}/{clearance.code}' if clearance.allowed else f'blocked/{clearance.code}'

    refs = [f'tactic:{tactic or "untagged"}', f'tier:{clearance.tier.value}']

    if clearance.action is not None:
        refs.append(f'destructive:{str(clearance.action.destructive).lower()}')

    if evidence_path:
        refs.append(f'evidence:{evidence_path}')

    if evidence_digest:
        refs.append(f'digest:{evidence_digest}')

    return ActionRecord(
        id          = record_id,
        created_at  = created_at,
        actor       = actor,
        resource    = objective.id,
        action      = action_key,
        outcome     = outcome,
        error_code  = None if clearance.allowed else clearance.code,
        object_refs = tuple(refs),
    )


def digest(record: ActionRecord) -> str:
    """
    The SHA-256 of one record — the same digest the system audit chain uses.
    """

    return audit_chain.row_digest(record)


def seal(records: Sequence[ActionRecord], prev_hash: str = GENESIS) -> Seal:
    """
    Seal a run's block of records onto a prior chain head.

    Args:
        records: The run's action records, in order.
        prev_hash: The chain head to build on — `GENESIS` for the first block.

    Returns:
        The seal: the block hash and the new chain head.
    """

    block = audit_chain.block_hash(records)

    return Seal(prev_hash=prev_hash, block_hash=block, chain_hash=audit_chain.chain_hash(prev_hash, block))


def verify(records: Sequence[ActionRecord], sealed: Seal) -> bool:
    """
    Whether a block of records still matches its seal.

    Recomputes the block hash and the chain head from the records and the
    seal's `prev_hash`; any change, insertion or deletion in the records (or a
    wrong anchor) makes them differ, so this returns False.
    """

    block = audit_chain.block_hash(records)

    return block == sealed.block_hash and audit_chain.chain_hash(sealed.prev_hash, block) == sealed.chain_hash
