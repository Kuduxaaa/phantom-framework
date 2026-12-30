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
from typing import Dict, Iterable, List, Optional, Sequence, Tuple

from app.core import audit_chain
from app.core.plan.actions import Clearance, Tier, clearance, for_phase
from app.core.plan.graph import Objective, Plan, Status
from app.core.plan.killchain import normalize


ACTED = frozenset({Status.COMPLETED, Status.BLOCKED})
"""The terminal statuses that mean an action was actually taken or decided —
completed (it ran) or blocked (it was attempted, refused or errored). A run's
audit trail accounts for these; an objective that never left the frontier is
not an action that happened and is left out."""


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
    reconstructed:   bool = False,
) -> ActionRecord:
    """
    Build the sealed record of one action the loop took for an objective.

    Args:
        objective: The objective the action ran for; its id is the resource, its
            terminal status is recorded as it stands, and its outcome (when it
            has one) is part of the recorded outcome.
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
        reconstructed: True when the record is rebuilt after the fact from the
            finished plan rather than written live when the gate decided — the
            clearance is then re-derived, not the decision that was logged at
            the time, so the record is marked `reconstructed:true` to say so.
            The record also carries the objective's real terminal state, so a
            re-derived clearance can always be read against what actually
            happened (a `state:completed` beside a re-derived `blocked/...`, say).

    Returns:
        The record, ready to seal.
    """

    action_key = clearance.action.key if clearance.action else (normalize(objective.phase) or 'proof')
    tactic     = clearance.action.tactic if clearance.action else normalize(objective.phase)

    result  = objective.outcome.value if objective.outcome else 'none'
    outcome = f'{result}/{clearance.code}' if clearance.allowed else f'blocked/{clearance.code}'

    refs = [f'tactic:{tactic or "untagged"}', f'tier:{clearance.tier.value}', f'state:{objective.status.value}']

    if reconstructed:
        refs.append('reconstructed:true')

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


def post_exploitation_objectives(plan: Plan) -> List[Objective]:
    """
    The plan's post-exploitation objectives, in the plan's declared order.

    Post-exploitation is the reach past proof — a foothold, a C2 session, a
    privilege escalation, a lateral hop, persistence, exfiltration — so this is
    every objective whose action class needs authority above the autonomous
    tier. Read-only recon and discovery, which the loop runs at the autonomous
    tier and already evidences as findings, are not post-exploitation actions
    and are left out; an objective that maps to no action class is left out too.

    This selects by action class only, whatever the objective's status, so it
    includes ones not yet run; `trail` narrows to the objectives a run actually
    acted on when it accounts for the run.

    Args:
        plan: The plan to read.

    Returns:
        The post-exploitation objectives, in plan order — the reach a run's
        audit trail may have to account for.
    """

    return [
        objective
        for objective in plan.objectives
        if (action := for_phase(objective.phase)) is not None and action.tier is not Tier.AUTONOMOUS
    ]


def trail(
    plan:             Plan,
    *,
    actor:            str,
    at:               datetime,
    granted:          Iterable[str] = (),
    approved:         Iterable[str] = (),
    evidence_digests: Optional[Dict[str, str]] = None,
) -> List[ActionRecord]:
    """
    Reconstruct the ordered audit records for a finished run's post-exploitation
    actions, so the engagement can be accounted for after the fact.

    For every post-exploitation objective the run actually acted on — completed
    or blocked, never one still on the frontier — this re-derives the gate's
    decision from the engagement's own grants (`clearance` is pure, so the tier,
    action class and clearance-or-refusal code are reproduced deterministically)
    and records the objective's terminal state, result and evidence in the shape
    the audit chain seals. The records are returned in plan order, ready for
    `seal`; `sealed_trail` does both in one call.

    This is a *reconstruction*, and every record says so (`reconstructed:true`):
    it re-derives each clearance from the grants passed here, which is not the
    same as the decision a live gate logged when the action ran — a real run
    whose driver passed no gate made no such decision at all. So a reconstructed
    record shows what the clearance *would be* under these grants, read against
    the objective's real `state:` (which the record also carries), not a logged
    history; the authoritative record is the one the backend writes when the
    gate decides and the action ends. What the finished plan does fix — each
    action's class, its terminal state and the evidence it left — is faithful.
    The wall-clock ``at`` and the ``actor`` are the run's, supplied by the caller
    (the service that holds the engagement), not invented here; each record's id
    is prefixed with its order so the sequence is preserved under a single
    reconstruction time.

    Args:
        plan: The finished (or in-progress) plan to account for.
        actor: The run or principal the actions are attributable to.
        at: The reconstruction timestamp carried by every record (timezone-aware).
        granted: The action-class keys the engagement granted for the run.
        approved: The ids of the objectives a human approved individually.
        evidence_digests: Optional objective-id to evidence-content digest, so a
            record's evidence reference is itself tamper-evident where a digest
            was computed.

    Returns:
        One `ActionRecord` per post-exploitation objective the run acted on, in
        plan order; objectives that never ran are not actions and are left out.
    """

    approved_set = set(approved)
    digests      = evidence_digests or {}
    acted        = [objective for objective in post_exploitation_objectives(plan) if objective.status in ACTED]
    records: List[ActionRecord] = []

    for index, objective in enumerate(acted):
        decision = clearance(objective.phase, granted=granted, approved=objective.id in approved_set)

        records.append(action_record(
            objective,
            decision,
            actor           = actor,
            created_at      = at,
            record_id       = f'{index:04d}:{objective.id}',
            evidence_path   = objective.evidence_path,
            evidence_digest = digests.get(objective.id),
            reconstructed   = True,
        ))

    return records


def sealed_trail(
    plan:      Plan,
    *,
    prev_hash: str = GENESIS,
    **kwargs,
) -> Tuple[List[ActionRecord], Seal]:
    """
    Build a run's post-exploitation records and seal them in one call.

    Args:
        plan: The plan to account for.
        prev_hash: The chain head to anchor the block to — `GENESIS` for the
            first block, otherwise the previous seal's `chain_hash`.
        **kwargs: The remaining arguments of `trail` (``actor``, ``at``,
            ``granted``, ``approved``, ``evidence_digests``).

    Returns:
        The records (in plan order) and the seal over them, which `verify`
        checks against the same records.
    """

    records = trail(plan, **kwargs)

    return records, seal(records, prev_hash)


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
