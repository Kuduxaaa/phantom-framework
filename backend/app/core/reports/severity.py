"""
Severity order, counts and the Markdown tables built from them.
"""

import re

from typing import Dict, List, Optional

from app.core.reports.document import FindingData


SEVERITIES = ('critical', 'high', 'medium', 'low', 'info')

SEVERITY_NAMES = {
    'critical': 'Critical',
    'high':     'High',
    'medium':   'Medium',
    'low':      'Low',
    'info':     'Informational',
}

RETEST_STATES = {
    'resolved':       'Fixed',
    'accepted':       'Risk accepted',
    'wont_fix':       'Risk accepted',
    'false_positive': 'Not an issue',
    'duplicate':      'Duplicate',
}


def rank(severity: str) -> int:
    """
    Sort key of a severity, most severe first.
    """

    return SEVERITIES.index(severity) if severity in SEVERITIES else len(SEVERITIES)


def counts(findings: List[FindingData]) -> Dict[str, int]:
    """
    Findings per severity, every severity present.
    """

    found = {severity: 0 for severity in SEVERITIES}

    for finding in findings:
        if finding.exists and finding.severity in found:
            found[finding.severity] += 1

    return found


def cell(value: Optional[str]) -> str:
    """
    A Markdown table cell: one line, pipes escaped, `-` for nothing.
    """

    if value is None or str(value).strip() == '':
        return '-'

    return ' '.join(str(value).split()).replace('|', '\\|')


def number(index: int) -> str:
    """
    The reference of the n-th finding (1-based), `F-01`.
    """

    return f'F-{index:02d}'


def severity_name(severity: str) -> str:
    """
    The display name of a severity value.
    """

    return SEVERITY_NAMES.get(severity, severity)


def counts_line(findings: List[FindingData]) -> str:
    """
    How many findings of each severity, in a sentence; severities without
    any are left out.
    """

    tally = counts(findings)
    total = sum(tally.values())
    parts = [f'{tally[severity]} {SEVERITY_NAMES[severity].lower()}' for severity in SEVERITIES if tally[severity]]

    return f'**{total} {"finding" if total == 1 else "findings"}:** {", ".join(parts)}.' if total else ''


def state_name(status: str) -> str:
    """
    A finding's status as the reader of a report needs it: open, fixed,
    accepted or not an issue. The steps of triage stay in the workstation.
    """

    return RETEST_STATES.get(status, 'Open')


def findings_table(findings: List[FindingData]) -> str:
    """
    One row per finding: reference, title, severity, affected asset, and
    the CVSS score and state when any finding has one to tell.
    """

    if not findings:
        return '_No findings are included in this report._'

    scored = any(finding.exists and finding.cvss_score for finding in findings)
    settled = any(finding.exists and finding.status in RETEST_STATES for finding in findings)
    names = ['Ref', 'Finding', 'Severity', *(['CVSS'] if scored else []), *(['State'] if settled else []), 'Where']
    rows = ['| ' + ' | '.join(names) + ' |', '|' + '---|' * len(names)]

    for index, finding in enumerate(findings, start=1):
        if not finding.exists:
            rows.append('| ' + ' | '.join([number(index), '(removed finding)', *['-'] * (len(names) - 2)]) + ' |')

            continue

        rows.append('| ' + ' | '.join([
            number(index),
            cell(finding.title),
            severity_name(finding.severity),
            *([cell(finding.cvss_score)] if scored else []),
            *([state_name(finding.status)] if settled else []),
            cell(finding.affected_url or finding.target),
        ]) + ' |')

    return '\n'.join(rows)


def fixes_table(findings: List[FindingData]) -> str:
    """
    The open findings in the order to fix them, each with the first
    sentence of its remediation. Nothing for a single finding.
    """

    open_ones = [(index, finding) for index, finding in enumerate(findings, start=1) if finding.exists and finding.status not in RETEST_STATES]

    if len(open_ones) < 2:
        return ''

    rows = ['| Ref | Finding | Severity | Fix |', '|---|---|---|---|']

    for index, finding in sorted(open_ones, key=lambda item: rank(item[1].severity)):
        text = ' '.join((finding.remediation or '').split())
        fix = re.split(r'(?<=[.!?])\s', text, maxsplit=1)[0]

        rows.append(f'| {number(index)} | {cell(finding.title)} | {severity_name(finding.severity)} | {cell(fix)} |')

    return '\n'.join(rows)


def retest_table(findings: List[FindingData]) -> str:
    """
    One row per finding with its retest state, read from its status.
    """

    if not findings:
        return '_No findings to retest._'

    rows = ['| Ref | Finding | Severity | Retest result |', '|---|---|---|---|']

    for index, finding in enumerate(findings, start=1):
        state = state_name(finding.status) if finding.exists else '-'
        title = cell(finding.title) if finding.exists else '(removed finding)'
        severity = severity_name(finding.severity) if finding.exists else '-'

        rows.append(f'| {number(index)} | {title} | {severity} | {state} |')

    return '\n'.join(rows)
