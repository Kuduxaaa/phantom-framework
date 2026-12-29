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
from typing import Dict, List, Optional, Tuple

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
