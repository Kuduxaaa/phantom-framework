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

import hashlib
import re

from dataclasses import dataclass
from typing import Any, Dict, Iterable, List, Mapping, Optional, Tuple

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

ID_LENGTH = 80
"""
The longest id a plan takes (`app.schemas.plan.Key`).
"""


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


def _fitted(head: str, text: str) -> str:
    """
    An id within what a plan takes. A deep path keeps its end, where the file
    and the line are, behind a digest of the whole that keeps ids apart.
    """

    whole = f'{head}{text}'

    if len(whole) <= ID_LENGTH:
        return whole

    digest = hashlib.sha256(whole.encode('utf-8')).hexdigest()[:8]

    return f'{head}{digest}-{text[-(ID_LENGTH - len(head) - len(digest) - 1):]}'


def sink_fact_id(sink: StaticSink) -> str:
    """
    The fact a confirmation objective produces: the code location itself, so
    proving it dynamically returns to the exact source line.
    """

    return _fitted('sink:', f'{sink.file}:{sink.line}')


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

        key = _fitted('dast-', _SLUG.sub('-', f'{sink.cwe}-{sink.file}-{sink.line}'.lower()).strip('-'))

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


_FILE_LINE = re.compile(r'^(?P<file>.+):(?P<line>\d+)$')
_ABSOLUTE_URL = re.compile(r'^[a-z][a-z0-9+.\-]*://', re.IGNORECASE)


def _as_line(value: Any) -> Optional[int]:
    """
    A positive source line, or None when the value is not one.
    """

    try:
        line = int(value)
    except (TypeError, ValueError):
        return None

    return line if line >= 1 else None


def _evidence(record: Mapping[str, Any]) -> Mapping[str, Any]:
    block = record.get('evidence')

    return block if isinstance(block, Mapping) else {}


def _source_location(record: Mapping[str, Any]) -> Optional[Tuple[str, int]]:
    """
    The source ``(file, line)`` a stored finding points back to, or None when
    it carries none to anchor a dynamic proof to.

    A source-code scan records the location in the finding's ``evidence.code``
    block as ``file`` and ``line`` (`app.core.findings.formats.source`), so
    that wins; a top-level ``evidence`` ``file``/``path`` and ``line`` is read
    next for other shapes; and finally an ``affected_url`` written as
    ``<path>:<line>`` — the location shape `…formats.sarif` records — but never
    an absolute URL (that is the live endpoint, not a source line).
    """

    evidence = _evidence(record)
    code = evidence.get('code') if isinstance(evidence.get('code'), Mapping) else {}

    file = code.get('file') or evidence.get('file') or evidence.get('path')
    line = _as_line(code.get('line')) or _as_line(evidence.get('line'))

    if file and line:
        return str(file), line

    url = (record.get('affected_url') or '').strip()

    if url and not _ABSOLUTE_URL.match(url):
        match = _FILE_LINE.match(url)

        if match:
            return match.group('file'), int(match.group('line'))

    return None


def endpoint_of(record: Mapping[str, Any]) -> Optional[str]:
    """
    The live URL a stored finding was reached through, or None. A structured
    ``evidence`` endpoint wins; otherwise an ``affected_url`` that is an
    absolute http(s)-style URL, never the ``file:line`` source form.
    """

    evidence = _evidence(record)

    for key in ('url', 'endpoint', 'request_url'):
        value = evidence.get(key)

        if value:
            return str(value)

    url = (record.get('affected_url') or '').strip()

    return url if _ABSOLUTE_URL.match(url) else None


def sinks_from_findings(records: Iterable[Mapping[str, Any]]) -> List[StaticSink]:
    """
    Project stored static findings into the static sinks the bridge confirms.

    Reads finding-shaped records read-only — the findings store is never
    touched — and keeps only those that carry a source ``(file, line)`` to tie
    a dynamic proof back to and a CWE to place the confirmation in a phase. A
    finding with no live endpoint still becomes a sink; `objectives_from_sinks`
    then skips it, so the one "no endpoint, nothing to confirm" rule stays in a
    single place and this projection stays thin. A finding with no source line
    is dropped rather than anchored to a fabricated one.

    Args:
        records: Finding-shaped mappings — ``title``, ``cwe_id`` (or ``cwe``),
            ``severity``, ``affected_url``, ``affected_parameter`` and an
            ``evidence`` block, as `app.core.findings` reports a stored
            finding. Severity is the lower-case name (``info`` … ``critical``).

    Returns:
        Static sinks, each tied to a source line, for `objectives_from_sinks`.
    """

    sinks: List[StaticSink] = []

    for record in records:
        cwe = (record.get('cwe_id') or record.get('cwe') or '').strip()

        if not cwe:
            continue

        location = _source_location(record)

        if location is None:
            continue

        file, line = location
        evidence = _evidence(record)

        sinks.append(StaticSink(
            title              = record.get('title') or f'{cwe} at {file}:{line}',
            cwe                = cwe,
            file               = file,
            line               = line,
            affected_url       = endpoint_of(record),
            affected_parameter = evidence.get('parameter') or record.get('affected_parameter'),
            severity           = record.get('severity') or 'medium',
        ))

    return sinks
