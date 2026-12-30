"""
The static-to-dynamic bridge (`docs/roadmap/m11-autonomous-operations.md`,
SAST↔DAST): turn a static-analysis sink into an operation-plan objective that
confirms it dynamically on the endpoint that reaches it.

A source-code scan (`app.core.findings.formats`) reports a tainted value
flowing to a dangerous call — a SQL string, a shell command, a template — and
names the code line, the CWE, and, when it could follow the route, the URL and
parameter the sink is reached through. On its own that is a suspicion: the
line looks exploitable, but nothing has shown it is reachable and live. This
module turns each such sink into a plan objective to *prove* it against the
running application, tagged with the kill-chain phase its weakness class sits
in, so the suspicion enters the same gated, chained control loop as every
other objective instead of sitting in a separate static report.

The objective produces one fact named for the code location
(`sink:<file>:<line>`). Completing the objective records that fact with the
dynamic evidence, so the proof returns to the exact source line the static
scan flagged — the round trip the bridge is for. Everything here is data: it
reads finding-shaped values and emits `app.schemas.plan.ObjectiveSpec`-shaped
dictionaries, and touches neither the scanners nor the findings store.
"""

import re

from dataclasses import dataclass
from typing import Any, Dict, Iterable, List, Optional

from app.core.plan.paths import SEVERITY_ORDER


# A sink's weakness class (by CWE) placed in the kill-chain phase its dynamic
# confirmation belongs to. An attacker-controlled value reaching a dangerous
# call is code the target runs on the attacker's behalf — execution — unless
# the class is more precisely something else: reflected markup is where a
# foothold starts, a forged server-side request is how the target's own
# network is discovered, and reading arbitrary files is collection.
_PHASE_BY_CWE: Dict[str, str] = {
    'CWE-89':  'execution',       # SQL injection
    'CWE-78':  'execution',       # OS command injection
    'CWE-94':  'execution',       # code injection
    'CWE-95':  'execution',       # eval injection
    'CWE-1336': 'execution',      # template injection
    'CWE-917': 'execution',       # expression-language injection
    'CWE-502': 'execution',       # deserialization
    'CWE-90':  'execution',       # LDAP injection
    'CWE-643': 'execution',       # XPath injection
    'CWE-79':  'initial-access',  # cross-site scripting
    'CWE-918': 'discovery',       # server-side request forgery
    'CWE-22':  'collection',      # path traversal
    'CWE-611': 'collection',      # XML external entity
}

_DEFAULT_PHASE = 'execution'

_SLUG = re.compile(r'[^a-z0-9]+')


@dataclass(frozen=True)
class StaticSink:
    """
    One sink a source-code scan reported, as the bridge needs it.

    Attributes:
        title: What the static scan called the weakness.
        cwe: Its CWE identifier, e.g. ``CWE-89``; places it in a phase.
        file: The source file the sink is in.
        line: The line of the dangerous call.
        affected_url: The URL the sink is reached through, when the scan could
            follow the route; without it there is no endpoint to confirm
            against and the sink is skipped.
        affected_parameter: The request parameter that carries the tainted
            value, when known.
        severity: The static scan's severity, for the objective's priority.
    """

    title:              str
    cwe:                str
    file:               str
    line:               int
    affected_url:       Optional[str] = None
    affected_parameter: Optional[str] = None
    severity:           str = 'medium'


def sink_fact_id(sink: StaticSink) -> str:
    """
    The fact a confirmation objective produces: the code location itself, so
    proving it dynamically returns to the exact source line.
    """

    return f'sink:{sink.file}:{sink.line}'


def phase_for(cwe: Optional[str]) -> str:
    """
    The kill-chain phase a sink's dynamic confirmation belongs to.
    """

    return _PHASE_BY_CWE.get((cwe or '').upper(), _DEFAULT_PHASE)


def _priority(severity: str) -> int:
    """
    A higher static severity confirms first.
    """

    try:
        return SEVERITY_ORDER.index(severity)
    except ValueError:
        return SEVERITY_ORDER.index('medium')


def objectives_from_sinks(sinks: Iterable[StaticSink]) -> List[Dict[str, Any]]:
    """
    Turn static sinks into dynamic-confirmation objectives.

    Each sink that names an endpoint becomes one objective: confirm this
    weakness on that endpoint, in the kill-chain phase its class sits in, at a
    priority set by the static severity. The objective produces the
    ``sink:<file>:<line>`` fact, so completing it ties the dynamic proof back
    to the source line. A sink with no endpoint to reach is skipped — there is
    nothing to confirm it against. Objective keys are unique and stable; two
    sinks at the same file and line collapse to one objective.

    Args:
        sinks: The static sinks to bridge.

    Returns:
        ObjectiveSpec-shaped dictionaries, ready to commit as a plan or to
        fold into an existing one by replan.
    """

    objectives: List[Dict[str, Any]] = []
    seen: set = set()

    for sink in sinks:
        if not sink.affected_url:
            continue

        key = _SLUG.sub('-', f'dast-{sink.cwe}-{sink.file}-{sink.line}'.lower()).strip('-')

        if key in seen:
            # The same weakness class at the same source line is one sink.
            continue

        seen.add(key)
        fact = sink_fact_id(sink)
        where = sink.affected_url + (f' ({sink.affected_parameter})' if sink.affected_parameter else '')

        objectives.append({
            'key':   key,
            'title': f'Confirm dynamically: {sink.title} at {where}',
            'phase': phase_for(sink.cwe),
            'priority': _priority(sink.severity),
            'parent_key': None,
            'produces_fact_ids': [fact],
            'prereqs': {
                'blocked_by': [],
                'any_of': [],
                'required_fact_ids': [],
            },
        })

    return objectives
