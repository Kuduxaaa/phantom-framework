"""
SARIF 2.1.0 for findings.

Export: one run with Phantom as the tool. Each distinct source (the
signature, or the title for findings recorded by hand) is a rule; each
finding is a result with `ruleId`, `level` from the severity, the title
as the message, the affected URL as the location and the Phantom fields
(id, target, severity, status, CVSS, CWE, CVE, parameter) in
`properties`.

Import reads results from every run: the title from the message (else
the rule's short description), severity from `properties.severity` or
`properties.security-severity` (a CVSS-like number) or the level, the
URL from the first location, CWE from the properties or a rule tag such
as `external/cwe/cwe-79`.

A result that points into source code (CodeQL, Semgrep and other static
analysers) keeps its file and line as the place, so two hits of a rule in
one file stay two findings. Its title is the rule, its message the
description, and the snippet and data flow the proof. It is tentative:
code alone does not show that the weakness can be reached. A result
suppressed in the tool is left out.
"""

import hashlib
import re

from typing import Any, Dict, Iterable, List, Optional, Set, Tuple
from urllib.parse import unquote

from app.core.findings.dedupe import normal_title, normal_url
from app.core.findings.formats.columns import normal_cwe


SCHEMA = 'https://json.schemastore.org/sarif-2.1.0.json'

FINGERPRINT = 'phantomStableId/v1'
"""
The key under `partialFingerprints` that carries a finding's stable
identity, so a tool can tell a run's new findings from the ones a
baseline already held.
"""


def fingerprint(record: Dict[str, Any]) -> str:
    """
    A stable identifier for a finding across scans: its source (signature
    or normalised title), its URL without query values, its parameter and
    its weakness class. The same weakness keeps the same fingerprint from
    run to run, so a baseline comparison can suppress what was already
    accepted.
    """

    parts = [
        str(record.get('signature') or normal_title(str(record.get('title') or ''))),
        normal_url(record.get('affected_url') or ''),
        str(record.get('affected_parameter') or ''),
        normal_cwe(record.get('cwe_id')) or '',
    ]

    return hashlib.sha1('\x1f'.join(parts).encode('utf-8')).hexdigest()[:16]


def baseline_fingerprints(document: Dict[str, Any]) -> Set[str]:
    """
    The stable fingerprints a prior SARIF export recorded, to compare a new
    run against.
    """

    found: Set[str] = set()

    for run in (document or {}).get('runs') or []:
        for result in run.get('results') or []:
            mark = (result.get('partialFingerprints') or {}).get(FINGERPRINT)

            if mark:
                found.add(str(mark))

    return found


def new_since(records: List[Dict[str, Any]], baseline: Iterable[str]) -> List[Dict[str, Any]]:
    """
    The findings whose fingerprint a baseline did not already hold: what a
    continuous-integration gate should fail on.
    """

    held = set(baseline)

    return [record for record in records if fingerprint(record) not in held]

LEVEL = {'critical': 'error', 'high': 'error', 'medium': 'warning', 'low': 'note', 'info': 'note'}

FROM_LEVEL = {'error': 'high', 'warning': 'medium', 'note': 'low', 'none': 'info'}

SECURITY_SEVERITY = {'critical': '9.8', 'high': '8.1', 'medium': '5.4', 'low': '2.0', 'info': '0.0'}
"""
A CVSS-like score per severity, for `security-severity`, so a severity
without a real CVSS still lands in the right band: a reader such as GitHub
code scanning keeps 9+ for critical, 7 for high, 4 for medium.
"""


def security_severity(record: Dict[str, Any]) -> Optional[str]:
    """
    The `security-severity` score for a rule: the finding's CVSS where it
    has one, else a representative score for its severity. This is what a
    continuous-integration reader uses to rank an alert.
    """

    try:
        if record.get('cvss_score') is not None and float(record['cvss_score']) > 0:
            return f'{float(record["cvss_score"]):.1f}'
    except (TypeError, ValueError):
        pass

    return SECURITY_SEVERITY.get(str(record.get('severity')).lower())


MAX_STEPS = 20

MAX_SNIPPET = 4_000


def rule_id(record: Dict[str, Any]) -> str:
    source = record.get('signature') or record.get('title') or 'finding'

    return re.sub(r'[^A-Za-z0-9._-]+', '-', str(source)).strip('-')[:120] or 'finding'


def to_sarif(records: List[Dict[str, Any]], version: str, baseline: Optional[Iterable[str]] = None) -> Dict[str, Any]:
    rules: Dict[str, Dict[str, Any]] = {}
    results = []
    held = set(baseline) if baseline is not None else None

    for record in records:
        rule = rule_id(record)

        if rule not in rules:
            tags = [f'external/cwe/{record["cwe_id"].lower()}'] if record.get('cwe_id') else []
            properties: Dict[str, Any] = {'tags': tags}
            score = security_severity(record)

            if score is not None:
                properties['security-severity'] = score

            rules[rule] = {'id': rule, 'shortDescription': {'text': record.get('title') or rule}, 'properties': properties}

        mark = fingerprint(record)
        result: Dict[str, Any] = {
            'ruleId':             rule,
            'level':              LEVEL.get(str(record.get('severity')).lower(), 'note'),
            'message':            {'text': record.get('title') or rule},
            'partialFingerprints': {FINGERPRINT: mark},
            'properties':         {name: record.get(name) for name in ('id', 'target', 'severity', 'status', 'cvss_score', 'cvss_vector', 'cwe_id', 'cve_id', 'affected_parameter', 'assignee') if record.get(name) not in (None, '')},
        }

        if held is not None:
            result['baselineState'] = 'unchanged' if mark in held else 'new'

        if record.get('affected_url'):
            result['locations'] = [{'physicalLocation': {'artifactLocation': {'uri': record['affected_url']}}}]

        if record.get('description'):
            result['message']['markdown'] = f'**{result["message"]["text"]}**\n\n{record["description"]}'

        results.append(result)

    return {
        '$schema': SCHEMA,
        'version': '2.1.0',
        'runs':    [{'tool': {'driver': {'name': 'Phantom', 'version': version, 'rules': list(rules.values())}}, 'results': results}],
    }


def severity_of(result: Dict[str, Any], rule: Optional[Dict[str, Any]] = None) -> str:
    """
    The severity of a result, from itself first and then from its rule,
    where static analysers state it.
    """

    rule = rule or {}
    stated = rule.get('properties') or {}
    properties = result.get('properties') or {}
    named = str(properties.get('severity') or '').lower()

    if named in LEVEL:
        return named

    try:
        score = float(properties.get('security-severity') or stated.get('security-severity'))
    except (TypeError, ValueError):
        score = None

    if score is not None:
        return 'critical' if score >= 9 else 'high' if score >= 7 else 'medium' if score >= 4 else 'low' if score > 0 else 'info'

    return FROM_LEVEL.get(str(result.get('level') or (rule.get('defaultConfiguration') or {}).get('level') or 'warning'), 'medium')


def cwe_of(result: Dict[str, Any], rule: Optional[Dict[str, Any]]) -> Optional[str]:
    properties = result.get('properties') or {}

    if properties.get('cwe_id'):
        return normal_cwe(properties['cwe_id'])

    for tag in ((rule or {}).get('properties') or {}).get('tags') or []:
        match = re.search(r'(?i)cwe[-/]?(\d+)', str(tag))

        if match:
            return f'CWE-{match.group(1)}'

    return None


def file_line(location: Any) -> Tuple[str, Optional[int]]:
    """
    The file a location names, or an empty text, and its line.
    """

    physical = (location or {}).get('physicalLocation') or {}
    path = unquote(str((physical.get('artifactLocation') or {}).get('uri') or ''))
    line = (physical.get('region') or {}).get('startLine')

    return path.removeprefix('file://'), line if isinstance(line, int) and line > 0 else None


def place_of(location: Any) -> str:
    """
    The `file:line` a location names, or an empty text.
    """

    path, line = file_line(location)

    return f'{path}:{line}' if path and line else path


def snippet_of(location: Any) -> str:
    physical = (location or {}).get('physicalLocation') or {}

    return next((text for name in ('contextRegion', 'region') if (text := (((physical.get(name) or {}).get('snippet') or {}).get('text') or '').strip('\n'))), '')[:MAX_SNIPPET]


def code_row(result: Dict[str, Any], rule: Optional[Dict[str, Any]], tool: str) -> Dict[str, Any]:
    """
    The parts of a row that a result in source code states differently.
    """

    location = result['locations'][0]
    file, line = file_line(location)
    name = str(result.get('ruleId') or (rule or {}).get('id') or '')
    short = str(((rule or {}).get('shortDescription') or {}).get('text') or '')
    title = short if short and name not in short else re.sub(r'[-_]+', ' ', re.split(r'[./]', name)[-1]).strip().capitalize()
    message = re.sub(r'\[([^\]]+)\]\(\d+\)', r'\1', str((result.get('message') or {}).get('text') or ''))
    flows = [step.get('location') for flow in (result.get('codeFlows') or [])[:1] for thread in (flow.get('threadFlows') or [])[:1] for step in thread.get('locations') or []]
    steps = [place for place in map(place_of, flows) if place][:MAX_STEPS]
    snippet = snippet_of(location)
    proof = [f'{place_of(location)}\n\n```\n{snippet}\n```' if snippet else '', 'Data flow:\n\n' + '\n'.join(f'{number}. {step}' for number, step in enumerate(steps, 1)) if steps else '']

    return {
        'title':        title or message,
        'affected_url': place_of(location),
        'description':  '\n\n'.join(part for part in (message, f'Found in the source code by {tool or "a SARIF tool"}, rule {name or "unnamed"}.') if part),
        'poc':          '\n\n'.join(part for part in proof if part),
        'confidence':   'tentative',
        'code':         True,
        'file':         file,
        'line':         line,
    }


def suppressed(result: Dict[str, Any]) -> bool:
    return any(((item or {}).get('status') or 'accepted') == 'accepted' for item in result.get('suppressions') or [])


def from_sarif(document: Dict[str, Any]) -> List[Dict[str, Any]]:
    """
    Flat finding rows from every result of every run.

    Raises:
        ValueError: Not a SARIF log.
    """

    if not isinstance(document, dict) or not isinstance(document.get('runs'), list):
        raise ValueError('Not a SARIF log: expected "runs"')

    rows = []

    for run in document['runs']:
        tool = (run or {}).get('tool') or {}
        driver = tool.get('driver') or {}
        rules = {rule.get('id'): rule for part in (*(tool.get('extensions') or []), driver) for rule in (part or {}).get('rules') or [] if isinstance(rule, dict)}

        for result in (run or {}).get('results') or []:
            if not isinstance(result, dict):
                rows.append({})
                continue

            if suppressed(result):
                continue

            rule = rules.get(result.get('ruleId') or (result.get('rule') or {}).get('id'))
            properties = result.get('properties') or {}
            message = result.get('message') or {}
            locations = result.get('locations') or [{}]
            uri = (((locations[0] or {}).get('physicalLocation') or {}).get('artifactLocation') or {}).get('uri')
            title = message.get('text') or ((rule or {}).get('shortDescription') or {}).get('text') or result.get('ruleId')

            row = {
                'title':              title,
                'severity':           severity_of(result, rule),
                'affected_url':       uri,
                'cwe_id':             cwe_of(result, rule),
                'target':             properties.get('target'),
                'status':             properties.get('status'),
                'cvss_score':         properties.get('cvss_score'),
                'cvss_vector':        properties.get('cvss_vector'),
                'cve_id':             properties.get('cve_id'),
                'affected_parameter': properties.get('affected_parameter'),
                'assignee':           properties.get('assignee'),
                'description':        f'Imported from {driver.get("name") or "a SARIF tool"}, rule {result.get("ruleId") or "unnamed"}.',
            }

            if uri and not re.match(r'(?i)https?://', str(uri)):
                row.update(code_row(result, rule, str(driver.get('name') or '')))

            rows.append({name: value for name, value in row.items() if value not in (None, '')})

    return rows
