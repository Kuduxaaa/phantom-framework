"""
Kill-chain coverage (`docs/roadmap/m12-kill-chain-post-exploitation.md`): the
operation plan read as progress across the phases of an engagement.

An objective's ``phase`` may name a MITRE ATT&CK Enterprise tactic; this
module maps the free-text phase to a canonical tactic and reports, in
kill-chain order, which tactics the plan has proven, which it is working,
which are only planned, and which it has not touched at all — so the gaps
in the chain are visible. It is pure: it derives coverage and never mutates.
"""

from dataclasses import dataclass, field
from typing import Dict, Iterable, List, Optional, Tuple

from app.core.plan.graph import Outcome, Plan, Status


TACTICS: Tuple[Tuple[str, str], ...] = (
    ('reconnaissance',       'Reconnaissance'),
    ('resource-development', 'Resource development'),
    ('initial-access',       'Initial access'),
    ('execution',            'Execution'),
    ('persistence',          'Persistence'),
    ('privilege-escalation', 'Privilege escalation'),
    ('defense-evasion',      'Defense evasion'),
    ('credential-access',    'Credential access'),
    ('discovery',            'Discovery'),
    ('lateral-movement',     'Lateral movement'),
    ('collection',           'Collection'),
    ('command-and-control',  'Command and control'),
    ('exfiltration',         'Exfiltration'),
    ('impact',               'Impact'),
)
"""The MITRE ATT&CK Enterprise tactics, in kill-chain order."""

ORDER = [key for key, _title in TACTICS]
TITLES = dict(TACTICS)

ENTRY = frozenset({'reconnaissance', 'resource-development', 'initial-access'})
"""The early tactics a chain must touch to count as starting from the way in."""

IMPACT = 'impact'
"""The terminal tactic a complete kill chain reaches — the objective itself."""

PROVEN_OUTCOMES = frozenset({Outcome.FINDING, Outcome.OBJECTIVE_MET})

# Common pentest shorthand mapped onto the canonical tactic keys.
SYNONYMS: Dict[str, str] = {
    'recon':                 'reconnaissance',
    'osint':                 'reconnaissance',
    'enumeration':           'discovery',
    'enum':                  'discovery',
    'weaponization':         'resource-development',
    'resource development':  'resource-development',
    'initial access':        'initial-access',
    'foothold':              'initial-access',
    'access':                'initial-access',
    'exploitation':          'execution',
    'exploit':               'execution',
    'rce':                   'execution',
    'privesc':               'privilege-escalation',
    'privilege escalation':  'privilege-escalation',
    'escalation':            'privilege-escalation',
    'evasion':               'defense-evasion',
    'defense evasion':       'defense-evasion',
    'creds':                 'credential-access',
    'credentials':           'credential-access',
    'credential access':     'credential-access',
    'lateral':               'lateral-movement',
    'lateral movement':      'lateral-movement',
    'pivot':                 'lateral-movement',
    'pivoting':              'lateral-movement',
    'c2':                    'command-and-control',
    'command and control':   'command-and-control',
    'exfil':                 'exfiltration',
    'exfiltration':          'exfiltration',
    'impact':                'impact',
}


@dataclass
class TacticCoverage:
    """
    One tactic's standing in the plan.

    status is ``proven`` when something in it is proven, ``attempted`` when
    work exists but nothing is proven yet, ``planned`` when only pending
    objectives map to it, and ``absent`` when the plan does not touch it.
    """

    tactic:     str
    title:      str
    status:     str
    total:      int = 0
    proven:     int = 0
    attempted:  int = 0
    pending:    int = 0
    objectives: List[str] = field(default_factory=list)


@dataclass(frozen=True)
class ChainReach:
    """
    How far along the kill chain a single attack path reaches.

    Attributes:
        tactics: The distinct tactics the path touches, in kill-chain order
            (titles).
        first: The earliest tactic it touches, or None if it names no tactic.
        last: The furthest tactic it touches, or None.
        span: How many distinct tactics it touches.
        from_entry: It touches an early tactic — reconnaissance, resource
            development or initial access — so it starts at the way in.
        reaches_impact: It reaches Impact, the objective itself.
        complete: It runs all the way — from the entry to impact. A complete
            chain is a demonstrated end-to-end attack, not a fragment.
    """

    tactics:        List[str]
    first:          Optional[str]
    last:           Optional[str]
    span:           int
    from_entry:     bool
    reaches_impact: bool
    complete:       bool


def reach(tactic_keys: Iterable[Optional[str]]) -> ChainReach:
    """
    The kill-chain reach of one path, from the tactics its links name.

    Args:
        tactic_keys: The canonical tactic of each link, in path order; None
            and unknown keys are ignored.

    Returns:
        Its reach — the span it covers and whether it runs from the entry all
        the way to impact.
    """

    present = sorted({key for key in tactic_keys if key in TITLES}, key=ORDER.index)
    from_entry = any(key in ENTRY for key in present)
    reaches_impact = IMPACT in present

    return ChainReach(
        tactics = [TITLES[key] for key in present],
        first = TITLES[present[0]] if present else None,
        last = TITLES[present[-1]] if present else None,
        span = len(present),
        from_entry = from_entry,
        reaches_impact = reaches_impact,
        complete = from_entry and reaches_impact,
    )


def normalize(phase: Optional[str]) -> Optional[str]:
    """
    The canonical tactic key an objective's phase names, or None when it
    names no tactic.
    """

    if not phase:
        return None

    key = phase.strip().lower()

    if key in TITLES:
        return key

    if key in SYNONYMS:
        return SYNONYMS[key]

    spaced = key.replace('_', ' ').replace('-', ' ')

    for tactic, title in TACTICS:
        if spaced == title.lower() or spaced == tactic.replace('-', ' '):
            return tactic

    return SYNONYMS.get(spaced)


def _status(proven: int, attempted: int, pending: int, total: int) -> str:
    if total == 0:
        return 'absent'

    if proven:
        return 'proven'

    if attempted:
        return 'attempted'

    return 'planned'


def coverage(plan: Plan) -> Tuple[List[TacticCoverage], TacticCoverage]:
    """
    Kill-chain coverage of a plan.

    Returns:
        The fourteen tactics in kill-chain order, each with its standing,
        and a final bucket for objectives whose phase names no tactic.
    """

    buckets: Dict[str, Dict[str, object]] = {key: {'proven': 0, 'attempted': 0, 'pending': 0, 'objectives': []} for key in ORDER}
    untagged: Dict[str, object] = {'proven': 0, 'attempted': 0, 'pending': 0, 'objectives': []}

    for objective in plan.objectives:
        tactic = normalize(objective.phase)
        bucket = buckets[tactic] if tactic else untagged

        bucket['objectives'].append(objective.id)  # type: ignore[attr-defined]

        if objective.status == Status.COMPLETED and objective.outcome in PROVEN_OUTCOMES:
            bucket['proven'] += 1  # type: ignore[operator]
        elif objective.status == Status.PENDING:
            bucket['pending'] += 1  # type: ignore[operator]
        else:
            bucket['attempted'] += 1  # type: ignore[operator]

    def build(key: str, title: str, data: Dict[str, object]) -> TacticCoverage:
        objectives = data['objectives']  # type: ignore[index]
        proven, attempted, pending = int(data['proven']), int(data['attempted']), int(data['pending'])  # type: ignore[arg-type]
        total = len(objectives)  # type: ignore[arg-type]

        return TacticCoverage(
            tactic = key,
            title = title,
            status = _status(proven, attempted, pending, total),
            total = total,
            proven = proven,
            attempted = attempted,
            pending = pending,
            objectives = list(objectives),  # type: ignore[arg-type]
        )

    tactics = [build(key, TITLES[key], buckets[key]) for key in ORDER]

    return tactics, build('untagged', 'Untagged', untagged)
