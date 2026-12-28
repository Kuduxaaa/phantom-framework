"""
The parts of the printable report page that are laid out rather than
written: the cover with the report's details, the contents, the severity
counts and the head of each finding.

They hold the same data as the Markdown (`app.core.reports.markdown`),
in a form a page can show better: a grid, a row of numbers, a badge.
"""

import re

from datetime import date
from typing import Dict, List

from app.core.reports.document import DocSection, FindingData, ReportDocument
from app.core.reports.html_inline import escape
from app.core.reports.severity import RETEST_STATES, SEVERITIES, SEVERITY_NAMES, counts, severity_name, state_name


SEVERITY_CELL = re.compile(r'<td>(' + '|'.join(SEVERITY_NAMES.values()) + r')</td>')

EXCHANGE_LABEL = re.compile(r'<p>(Request|Response)</p>(?=\n<pre>)')

COUNTS_LINE = re.compile(r'<p><strong>\d+ findings?:</strong>[^\n]*</p>\n?')

LONG_TOC = 5
"""
Sections from which a report gets a table of contents.
"""


def day(value: str) -> str:
    """
    An ISO date as `1 December 2026`; anything else as written.
    """

    try:
        parsed = date.fromisoformat(str(value).strip())
    except ValueError:
        return str(value).strip()

    return f'{parsed.day} {parsed.strftime("%B %Y")}'


def badge(severity: str) -> str:
    """
    A severity as a coloured badge.
    """

    level = severity if severity in SEVERITIES else 'info'

    return f'<span class="badge is-{level}">{escape(severity_name(severity))}</span>'


def details(document: ReportDocument) -> str:
    """
    Who the report is for and by, when the test took place and the
    version, as a grid; fields without a value are left out.
    """

    meta = document.meta
    period = ' – '.join(day(meta[key]) for key in ('start_date', 'end_date') if meta.get(key))

    rows = [
        ('Client', meta.get('client')),
        ('Program', meta.get('program')),
        ('Tested by', meta.get('tester')),
        ('Tested', period),
        ('Version', meta.get('version')),
    ]

    cells = [f'<div><dt>{label}</dt><dd>{escape(str(value).strip())}</dd></div>' for label, value in rows if value and str(value).strip()]

    return f'<dl class="details">{"".join(cells)}</dl>' if cells else ''


def cover(document: ReportDocument) -> str:
    """
    The head of the report: organisation, title, state and details.
    """

    org = (document.branding.get('org_name') or '').strip()
    state = '' if document.status == 'final' else f'<span class="state">{escape(document.status.replace("_", " ").capitalize())}</span>'
    top = f'<p class="org">{escape(org)}{state}</p>' if org or state else ''

    return f'<header class="cover">\n{top}\n<h1>{escape(document.title)}</h1>\n{details(document)}\n</header>'


def tally(findings: List[FindingData]) -> str:
    """
    The findings by severity as a row of numbers over one bar.
    """

    found = {severity: count for severity, count in counts(findings).items() if count}

    if not found:
        return ''

    numbers = ''.join(f'<div class="is-{severity}"><b>{count}</b><span>{SEVERITY_NAMES[severity]}</span></div>' for severity, count in found.items())
    bar = ''.join(f'<i class="is-{severity}" style="flex-grow:{count}"></i>' for severity, count in found.items())

    return f'<div class="tally"><div class="bar">{bar}</div><div class="numbers">{numbers}</div></div>'


def contents(sections: List[DocSection], numbers: Dict[int, str]) -> str:
    """
    The table of contents with links inside the page; a short report
    needs none.
    """

    if len(sections) < LONG_TOC:
        return ''

    rows = []

    for section in sections:
        number = numbers.get(section.id)
        label = f'<span>{number}</span>' if number else ''
        level = badge(section.finding.severity) if number and section.finding and section.finding.exists else ''
        kind = ' class="is-finding"' if number else ''
        rows.append(f'<li{kind}><a href="#s{section.id}">{label}<em>{escape(section.title)}</em>{level}</a></li>')

    return f'<nav class="contents"><h2>Contents</h2><ol>{"".join(rows)}</ol></nav>'


def finding_head(section: DocSection, number: str) -> str:
    """
    A finding's reference, badge and title, and what is known about it.
    """

    finding = section.finding

    if finding is None or not finding.exists:
        return f'<header class="finding-head"><p><span class="ref">{escape(number)}</span></p><h3>{escape(section.title)}</h3></header>'

    asset = finding.affected_url or finding.target

    rows = [
        ('Where', f'<code>{escape(asset)}</code>' if asset else ''),
        ('Parameter', f'<code>{escape(finding.affected_parameter)}</code>' if finding.affected_parameter else ''),
        ('CVSS', escape(finding.cvss_score or '')),
        ('Weakness', escape(', '.join(value for value in (finding.cwe_id, finding.cve_id) if value))),
        ('State', state_name(finding.status) if finding.status in RETEST_STATES else ''),
        ('Confidence', 'Tentative — a suspected lead, not independently proven' if finding.confidence == 'tentative' else ''),
    ]

    cells = ''.join(f'<div><dt>{label}</dt><dd>{value}</dd></div>' for label, value in rows if value)
    grid = f'<dl class="details">{cells}</dl>' if cells else ''

    return (
        f'<header class="finding-head"><p><span class="ref">{escape(number)}</span>{badge(finding.severity)}</p>'
        f'<h3>{escape(section.title)}</h3>{grid}</header>'
    )


def dressed(content: str, findings: List[FindingData], tables: bool) -> str:
    """
    A rendered section with its request and response labels marked, and,
    in the generated tables, severities as badges and the counts as a
    row of numbers.
    """

    html = EXCHANGE_LABEL.sub(r'<p class="exchange">\1</p>', content)

    if not tables:
        return html

    html = COUNTS_LINE.sub(lambda _: tally(findings) + '\n', html, count=1)

    return SEVERITY_CELL.sub(lambda match: '<td>' + badge(next(key for key, name in SEVERITY_NAMES.items() if name == match.group(1))) + '</td>', html)
