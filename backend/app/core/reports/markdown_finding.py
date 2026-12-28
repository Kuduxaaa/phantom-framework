"""
A finding section in Markdown: the finding's fields read live (or from a
snapshot), the researcher's own text, the evidence requests and files,
and the weakness references.
"""

import re

from typing import Any, Dict, List, Optional

from app.core.findings.standards import standards_of
from app.core.reports.document import DocSection, EvidenceData, FileEvidenceData, FindingData
from app.core.reports.references import Labels, as_text
from app.core.reports.severity import RETEST_STATES, cell, severity_name, state_name


REQUEST_LINE = re.compile(r'^[A-Z]{3,10} \S+ HTTP/\d(\.\d)?\s*$')

ADDRESS = re.compile(r'^https?://\S+$', re.I)

CWE_NUMBER = re.compile(r'^(?:CWE-)?(\d{1,5})$', re.I)

CVE_ID = re.compile(r'^CVE-\d{4}-\d{4,}$', re.I)


def code(value: str) -> str:
    """
    Inline code that survives backticks in the value.
    """

    text = ' '.join(str(value).split())
    longest = max((len(run) for run in re.findall(r'`+', text)), default=0)
    fence = '`' * (longest + 1)
    pad = ' ' if text.startswith('`') or text.endswith('`') else ''

    return f'{fence}{pad}{text}{pad}{fence}'


def fenced(text: str, language: str = '') -> str:
    """
    A fenced code block that survives fences in the text.
    """

    longest = max((len(run) for run in re.findall(r'`{3,}', text)), default=2)
    fence = '`' * (longest + 1)

    return f'{fence}{language}\n{text.rstrip()}\n{fence}'


def steps(poc: str, labels: Labels, raw: bool) -> str:
    """
    The proof of concept: a raw HTTP request, a command or a lone address
    becomes a code block, anything else is Markdown as written.
    """

    first = poc.lstrip().split('\n', 1)[0]

    if first.startswith('curl '):
        return fenced(poc.strip('\n'), 'sh')

    if '\n' not in poc.strip() and ADDRESS.match(poc.strip()):
        return f'Open this address:\n\n{fenced(poc.strip())}'

    if REQUEST_LINE.match(first):
        return fenced(poc.strip('\n'), 'http')

    return as_text(poc, labels, raw).strip()


def evidence_line(item: EvidenceData) -> str:
    """
    One evidence request: method and URL, status, capture time and source.
    One that is only listed names its id in the workstation too.
    """

    if not item.exists:
        return f'- (removed request {item.flow_id})'

    status = f' → {item.status_code}' if item.status_code is not None else ' → no response'
    captured = f', captured {item.captured_at}' if item.captured_at else ''

    source = item.source or 'proxy'
    origin = source if item.request else f'{source}, request {item.flow_id}'

    return f'- {code(item.method + " " + item.url)}{status}{captured} ({origin})'


def size_text(size: int) -> str:
    """
    A byte count in the largest whole unit.
    """

    value = float(size)

    for unit in ('B', 'KB', 'MB', 'GB'):
        if value < 1024 or unit == 'GB':
            return f'{int(value)} {unit}' if unit == 'B' else f'{value:.1f} {unit}'

        value /= 1024

    return f'{size} B'


def file_line(item: FileEvidenceData) -> str:
    """
    One evidence file: name, pinned revision, size, SHA-256 and the note
    saying what it shows.
    """

    revision = f'revision {item.revision}, ' if item.revision is not None else ''
    gone = ', deleted from the workspace' if not item.exists else ''
    note = f' — {cell(item.note)}' if item.note else ''

    return f'- {code(item.name)} ({revision}{size_text(item.size)}{gone}), SHA-256 {code(item.sha256)}{note}'


def evidence_list(items: List[EvidenceData]) -> str:
    """
    The evidence requests as a Markdown list.
    """

    return '\n'.join(evidence_line(item) for item in items)


def exchanges(items: List[EvidenceData], poc: str) -> str:
    """
    The evidence requests with what was sent and what came back. A request
    already written out as the steps is not repeated.
    """

    parts = []

    for item in items:
        parts.append(evidence_line(item))

        if item.request:
            same = item.request.split() == poc.split()
            parts.append('Request: as in the steps to reproduce.' if same else f'Request\n\n{fenced(item.request, "http")}')

        if item.response:
            parts.append(f'Response\n\n{fenced(item.response, "http")}')

    return '\n\n'.join(parts)


def match_line(match: Dict[str, Any]) -> str:
    """
    One scanner match: method, URL and status, and beneath it the payload
    sent and the text that matched — the proof itself, so the report shows
    why the check fired, not only where.
    """

    method = str(match.get('method') or 'GET')
    url = str(match.get('url') or '')
    status = match.get('status_code') or '-'
    head = f'- {code(method + " " + url)} → {status}'

    proof = []
    payload = match.get('payload')
    excerpt = match.get('excerpt')

    if payload not in (None, ''):
        proof.append(f'sent {code(str(payload))}')

    if excerpt:
        proof.append(f'matched {code(str(excerpt))}')

    return f'{head}  \n  {" · ".join(proof)}' if proof else head


def references(finding: FindingData) -> List[str]:
    """
    Links to the weakness and vulnerability records of a finding.
    """

    found = []
    cwe = CWE_NUMBER.match((finding.cwe_id or '').strip())

    if cwe:
        found.append(f'- [CWE-{cwe.group(1)}](https://cwe.mitre.org/data/definitions/{cwe.group(1)}.html)')

    elif finding.cwe_id:
        found.append(f'- {cell(finding.cwe_id)}')

    for standard in standards_of(finding.cwe_id):
        found.append(f'- [{standard.framework} {standard.id}]({standard.url}): {cell(standard.title)}')

    if finding.cve_id and CVE_ID.match(finding.cve_id.strip()):
        cve = finding.cve_id.strip().upper()
        found.append(f'- [{cve}](https://www.cve.org/CVERecord?id={cve})')

    elif finding.cve_id:
        found.append(f'- {cell(finding.cve_id)}')

    return found


def facts(finding: FindingData) -> str:
    """
    What is known about the finding, one line each: severity, scores and
    weakness, a state other than open, a tentative confidence, and where
    it is. Fields without a value are left out — a `firm` or `certain`
    confidence says nothing a reader would not already assume.
    """

    asset = finding.affected_url or finding.target
    parameter = f', parameter {code(finding.affected_parameter)}' if finding.affected_parameter else ''

    lines = [
        ('Severity', severity_name(finding.severity) + (f' (CVSS {finding.cvss_score})' if finding.cvss_score else '')),
        ('State', state_name(finding.status) if finding.status in RETEST_STATES else ''),
        ('Confidence', 'Tentative — a suspected lead (such as a version match), not independently proven' if finding.confidence == 'tentative' else ''),
        ('Weakness', ', '.join(value for value in (finding.cwe_id, finding.cve_id) if value)),
        ('Where', f'{code(asset)}{parameter}' if asset else ''),
    ]

    return '  \n'.join(f'**{label}:** {value}' for label, value in lines if value)


def render_finding(section: DocSection, number: Optional[str], labels: Labels, raw: bool, shown: bool = True, headed: bool = True) -> str:
    """
    One finding section, heading included.

    Args:
        section: The section, with its finding resolved.
        number: Its reference (`F-01`), None when excluded from numbering.
        labels: Current labels of referenced objects.
        raw: Keep reference syntax.
        shown: Write the evidence requests and responses out.
        headed: Start with the heading and the facts; a format that lays
            them out itself leaves them out.

    Returns:
        Markdown.
    """

    finding = section.finding or FindingData(id=0, exists=False)
    prefix = f'{number} · ' if number else ''
    parts = [f'### {prefix}{section.title}'] if headed else []

    if not finding.exists:
        parts.append(f'> The finding this section showed no longer exists (finding {finding.id}).')

    else:
        parts += [facts(finding)] if headed else []

        if finding.description:
            parts += ['#### Description', as_text(finding.description, labels, raw).strip()]

        if finding.poc:
            parts += ['#### Steps to reproduce', steps(finding.poc, labels, raw)]

    if section.body.strip():
        parts.append(as_text(section.body, labels, raw).strip())

    if finding.exists and finding.remediation:
        parts += ['#### Remediation', as_text(finding.remediation, labels, raw).strip()]

    if section.evidence:
        parts += ['#### Evidence', exchanges(section.evidence, finding.poc or '') if shown else evidence_list(section.evidence)]

    if section.files:
        parts += ['#### Evidence files', '\n'.join(file_line(item) for item in section.files)]

    if finding.exists and finding.matches:
        parts += ['#### Scanner matches', '\n'.join(match_line(match) for match in finding.matches)]

    links = references(finding) if finding.exists else []

    if links:
        parts += ['#### References', '\n'.join(links)]

    return '\n\n'.join(parts)
