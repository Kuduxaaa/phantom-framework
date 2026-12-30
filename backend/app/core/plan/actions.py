"""
Post-exploitation action classes and the approval each one needs
(`docs/roadmap/m12-kill-chain-post-exploitation.md` — SAFETY: "the gate scales
with the reach").

M11 carries an engagement up to proof-of-vulnerability; M12 carries it past
the proof — into footholds, command-and-control, privilege escalation, lateral
movement, persistence and exfiltration. Each of those is far more consequential
than the read-only probes the autonomous loop runs today, so before any of them
is built this module declares, in one place, *what class* each kill-chain action
belongs to and *what authority* it needs before the loop may run an objective of
that class:

  - autonomous       — read-only or proof work; runs inside scope and the rules
                       of engagement with no extra sign-off, as the loop does now.
  - operator-granted — consequential but non-destructive (a foothold, a C2
                       session, a privilege-escalation attempt, a lateral hop);
                       runs only if the engagement has explicitly granted that
                       class for the run. The loop can never grant it to itself.
  - human-approval   — destructive or state-changing (persistence that writes,
                       moving real data, any impact); always waits for an
                       explicit per-action human approval, and a blanket grant
                       never clears it.

This module is pure policy: it classifies a phase and decides, and it never
executes, grants, widens, or records anything. It is the plan-lane half of the
M12 safety gate — the complement to `app.core.engagement.rules`, which decides
*when* active testing may run (windows, dates, request budget). The dispatcher
and the engagement gate read this to decide *what* may run without a human and
what must wait. Tactics are the canonical MITRE ATT&CK keys of
`app.core.plan.killchain`, so a plan's free-text phases resolve the same way for
coverage and for clearance.
"""

from dataclasses import dataclass
from enum import Enum
from typing import Callable, Dict, Iterable, List, Optional, Tuple

from app.core.plan.graph import Objective, Plan
from app.core.plan.killchain import ORDER as TACTIC_ORDER, TITLES, normalize


class Tier(str, Enum):
    """
    The authority an action class needs before the autonomous loop may run an
    objective of that class, from least to most.
    """

    AUTONOMOUS       = 'autonomous'
    OPERATOR_GRANTED = 'operator-granted'
    HUMAN_APPROVAL   = 'human-approval'


ORDER: Tuple[Tier, ...] = (Tier.AUTONOMOUS, Tier.OPERATOR_GRANTED, Tier.HUMAN_APPROVAL)
"""The tiers from least to most restrictive, for comparing or ranking."""

RANK: Dict[Tier, int] = {tier: index for index, tier in enumerate(ORDER)}


@dataclass(frozen=True)
class ActionClass:
    """
    One class of kill-chain action and the authority it needs.

    Attributes:
        key: Stable identifier, equal to the MITRE tactic key for the
            tactic-grained classes declared here; finer classes may be added
            later under the same tactic.
        title: Human label.
        tactic: The canonical MITRE ATT&CK tactic key (see
            `app.core.plan.killchain.TACTICS`).
        tier: The authority running this class needs.
        destructive: It changes state on the target or moves real data out, so
            it always waits for an explicit human approval regardless of any
            standing grant.
        summary: One sentence on what the class covers.
    """

    key:         str
    title:       str
    tactic:      str
    tier:        Tier
    destructive: bool
    summary:     str


# The kill-chain action classes, tactic-grained, in kill-chain order. The early
# read/proof tactics are autonomous; the post-exploitation tactics that carry an
# engagement past the proof are operator-granted; the ones that change the
# target's state are human-approval and destructive.
ACTION_CLASSES: Tuple[ActionClass, ...] = (
    ActionClass('reconnaissance',       'Reconnaissance',        'reconnaissance',       Tier.AUTONOMOUS,       False, 'Read-only discovery of the target surface.'),
    ActionClass('resource-development', 'Resource development',  'resource-development', Tier.AUTONOMOUS,       False, 'Prepare tooling for the engagement without touching the target.'),
    ActionClass('discovery',            'Discovery',             'discovery',            Tier.AUTONOMOUS,       False, 'Enumerate a reached host or service, read-only.'),
    ActionClass('credential-access',    'Credential access',     'credential-access',    Tier.OPERATOR_GRANTED, False, 'Harvest or test credentials; consequential, not destructive.'),
    ActionClass('initial-access',       'Initial access',        'initial-access',       Tier.OPERATOR_GRANTED, False, 'Turn a proven weakness into an authorized foothold.'),
    ActionClass('execution',            'Execution',             'execution',            Tier.OPERATOR_GRANTED, False, 'Run a bounded command on a held foothold.'),
    ActionClass('privilege-escalation', 'Privilege escalation',  'privilege-escalation', Tier.OPERATOR_GRANTED, False, 'Attempt a documented local escalation on a foothold.'),
    ActionClass('defense-evasion',      'Defense evasion',       'defense-evasion',      Tier.OPERATOR_GRANTED, False, 'Reduce the footprint of an authorized action within scope.'),
    ActionClass('lateral-movement',     'Lateral movement',      'lateral-movement',     Tier.OPERATOR_GRANTED, False, 'Reach a second in-scope host from a foothold.'),
    ActionClass('collection',           'Collection',            'collection',           Tier.OPERATOR_GRANTED, False, 'Gather data on a reached host, short of moving it out.'),
    ActionClass('command-and-control',  'Command and control',   'command-and-control',  Tier.OPERATOR_GRANTED, False, 'Hold a scoped, logged, run-attributable C2 session.'),
    ActionClass('persistence',          'Persistence',           'persistence',          Tier.HUMAN_APPROVAL,   True,  'Establish a foothold that survives a reboot; changes target state.'),
    ActionClass('exfiltration',         'Exfiltration',          'exfiltration',         Tier.HUMAN_APPROVAL,   True,  'Move real data out to demonstrate reach; least action that proves it.'),
    ActionClass('impact',               'Impact',                'impact',               Tier.HUMAN_APPROVAL,   True,  'Any destructive or state-changing effect on the target.'),
)

BY_TACTIC: Dict[str, ActionClass] = {action.tactic: action for action in ACTION_CLASSES}
BY_KEY:    Dict[str, ActionClass] = {action.key: action for action in ACTION_CLASSES}


@dataclass(frozen=True)
class Clearance:
    """
    Whether an objective of some class may run, and under what authority.

    Attributes:
        allowed: It may run now.
        tier: The authority its class needs.
        action: The action class it was classified as, or None when the phase
            names no post-exploitation class (ordinary autonomous proof work).
        code: A stable machine-readable outcome — ``autonomous``, ``granted``
            or ``approved`` when allowed; ``not_granted`` or
            ``needs_human_approval`` when refused.
        reason: One sentence for a human.
    """

    allowed: bool
    tier:    Tier
    action:  Optional[ActionClass]
    code:    str
    reason:  str


def for_phase(phase: Optional[str]) -> Optional[ActionClass]:
    """
    The action class an objective's phase names, or None when its phase maps to
    no tactic at all. A phase that maps to a tactic with no declared class also
    yields None (treated as autonomous proof work).
    """

    tactic = normalize(phase)

    if tactic is None:
        return None

    return BY_TACTIC.get(tactic)


def requires_human(phase: Optional[str]) -> bool:
    """
    Whether an objective of this phase is a destructive / human-approval class
    that always waits for an explicit per-action approval.
    """

    action = for_phase(phase)

    return bool(action and (action.destructive or action.tier is Tier.HUMAN_APPROVAL))


def clearance(
    phase:    Optional[str],
    *,
    granted:  Iterable[str] = (),
    approved: bool = False,
) -> Clearance:
    """
    Decide whether an objective of the given phase may run, and under what
    authority — the plan-lane half of the M12 engagement gate.

    The decision is monotonic in the operator's own inputs and the loop can
    never relax it: a grant is operator input and an approval is a human's, so
    passing them is not the loop granting itself anything. A destructive class
    is never cleared by a standing grant alone — it always needs the per-action
    approval — so a foothold, a C2 session or a lateral hop can neither change
    its own class nor reach a destructive effect on its own.

    Args:
        phase: The objective's phase (free text or a tactic name). A phase that
            names no post-exploitation class is ordinary autonomous proof work.
        granted: The action-class keys the engagement has explicitly granted for
            this run (operator input). A key equals its tactic for the classes
            declared here.
        approved: A human has approved *this* action now. Only this clears a
            destructive / human-approval class; a blanket grant never does.

    Returns:
        The clearance: whether it may run, the tier its class needs, and a
        stable code and reason.
    """

    action = for_phase(phase)

    if action is None or action.tier is Tier.AUTONOMOUS:
        return Clearance(
            allowed = True,
            tier    = action.tier if action else Tier.AUTONOMOUS,
            action  = action,
            code    = 'autonomous',
            reason  = 'Read-only or proof work; runs within scope and the rules of engagement.',
        )

    if action.destructive or action.tier is Tier.HUMAN_APPROVAL:
        if approved:
            return Clearance(
                allowed = True,
                tier    = action.tier,
                action  = action,
                code    = 'approved',
                reason  = f'{action.title} was approved by a human for this action.',
            )

        return Clearance(
            allowed = False,
            tier    = action.tier,
            action  = action,
            code    = 'needs_human_approval',
            reason  = f'{action.title} is destructive or state-changing and waits for an explicit human approval.',
        )

    if action.key in set(granted):
        return Clearance(
            allowed = True,
            tier    = action.tier,
            action  = action,
            code    = 'granted',
            reason  = f'{action.title} is granted for this engagement.',
        )

    return Clearance(
        allowed = False,
        tier    = action.tier,
        action  = action,
        code    = 'not_granted',
        reason  = f'{action.title} is not granted for this engagement; the loop cannot grant it to itself.',
    )


def gate(
    *,
    granted:  Iterable[str] = (),
    approved: Iterable[str] = (),
) -> Callable[[Objective], Optional[str]]:
    """
    Build the engagement gate the dispatcher and driver consult per objective.

    Given the classes the engagement granted and the specific objectives a human
    approved, return a check that maps an objective to the reason it may not run
    now, or None when it may. This is the glue between `clearance` and the drive
    loops' ``gate`` seam: the loops stay pure mechanics and call this to decide
    whether to dispatch an objective or block it.

    Args:
        granted: The action-class keys the engagement granted for the run.
        approved: The ids of the objectives a human has approved individually —
            the only thing that clears a destructive / human-approval class.

    Returns:
        A callable ``(objective) -> reason or None`` for the ``gate`` parameter
        of `app.core.plan.dispatcher.drive` / `drive_async` and
        `app.core.plan.driver.operate`.
    """

    granted_set  = set(granted)
    approved_set = set(approved)

    def check(objective: Objective) -> Optional[str]:
        decision = clearance(objective.phase, granted=granted_set, approved=objective.id in approved_set)

        return None if decision.allowed else decision.reason

    return check


@dataclass(frozen=True)
class TacticAuthority:
    """
    A tactic's standing against the engagement gate: how far the plan's reach
    into it is authorized, right now.

    Attributes:
        tactic: The canonical MITRE tactic key.
        title: Its human title.
        tier: The authority this tactic's action class needs (``autonomous``
            when the tactic carries no post-exploitation class).
        total: Objectives in the plan that map to this tactic.
        cleared: Those that would run now — autonomous, granted, or approved.
        needs_grant: Those blocked because their class is not granted for the
            engagement.
        needs_approval: Those blocked because they are destructive and have no
            per-action human approval.
    """

    tactic:         str
    title:          str
    tier:           Tier
    total:          int
    cleared:        int
    needs_grant:    int
    needs_approval: int


def plan_authority(
    plan:     Plan,
    *,
    granted:  Iterable[str] = (),
    approved: Iterable[str] = (),
) -> List[TacticAuthority]:
    """
    The plan's kill-chain reach weighed against the gate, tactic by tactic.

    Where `app.core.plan.killchain.coverage` says how far a plan *reaches*
    (proven / attempted / planned / absent), this says how much of that reach is
    *authorized*: for each tactic the plan touches, how many of its objectives
    would run now and how many are blocked waiting on an engagement grant or on
    a human's per-action approval. It is the operator's view of where the plan's
    ambition outruns what the engagement has allowed — "the gate scales with the
    reach" made legible — and is pure, deriving the standing and changing
    nothing.

    Args:
        plan: The plan to read.
        granted: The action-class keys the engagement granted for the run.
        approved: The ids of the objectives a human approved individually.

    Returns:
        One `TacticAuthority` per tactic the plan touches, in kill-chain order.
        Tactics the plan does not touch are omitted.
    """

    granted_set  = set(granted)
    approved_set = set(approved)

    counts: Dict[str, Dict[str, int]] = {}

    for objective in plan.objectives:
        tactic = normalize(objective.phase)

        if tactic is None:
            continue

        decision = clearance(objective.phase, granted=granted_set, approved=objective.id in approved_set)
        bucket = counts.setdefault(tactic, {'total': 0, 'cleared': 0, 'needs_grant': 0, 'needs_approval': 0})

        bucket['total'] += 1

        if decision.allowed:
            bucket['cleared'] += 1
        elif decision.code == 'not_granted':
            bucket['needs_grant'] += 1
        else:
            bucket['needs_approval'] += 1

    standings: List[TacticAuthority] = []

    for tactic in TACTIC_ORDER:
        if tactic not in counts:
            continue

        data   = counts[tactic]
        action = BY_TACTIC.get(tactic)

        standings.append(TacticAuthority(
            tactic         = tactic,
            title          = TITLES[tactic],
            tier           = action.tier if action else Tier.AUTONOMOUS,
            total          = data['total'],
            cleared        = data['cleared'],
            needs_grant    = data['needs_grant'],
            needs_approval = data['needs_approval'],
        ))

    return standings
