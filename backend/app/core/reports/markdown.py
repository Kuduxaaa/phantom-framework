"""
A resolved report as Markdown.

The technical view renders every included section; the executive view
keeps the summary and the severity tables. References become the text a
reader sees unless `raw` keeps the syntax. Finding sections are numbered
`F-01`, `F-02`... in report order, and the appendix ends with the source
of every finding and evidence request (provenance). The HTML page is
built from the same section renderings (`app.core.reports.html_page`).
"""

import json

from dataclasses import dataclass
from typing import Dict, List

from app.core.reports.document import DocSection, ReportDocument
from app.core.reports.kinds import EXECUTIVE_KINDS, ReportView, SectionKind
from app.core.reports.markdown_finding import evidence_list, render_finding
from app.core.reports.references import as_text
from app.core.reports.severity import counts_line, findings_table, fixes_table, number, retest_table


META_FIELDS = (
    ('client', 'Client'),
    ('program', 'Program'),
    ('tester', 'Tester'),
    ('start_date', 'Start'),
    ('end_date', 'End'),
    ('version', 'Version'),
)


@dataclass(frozen=True)
class RenderOptions:
    """
    How to render.

    Attributes:
        view: Technical (everything) or executive (summary and tables).
        front_matter: Start Markdown with a YAML front matter.
        raw: Keep `[[kind:id]]` references instead of their text.
        exchanges: Show the evidence requests and responses in full.
    """

    view:         ReportView = ReportView.TECHNICAL
    front_matter: bool = True
    raw:          bool = False
    exchanges:    bool = True


def visible(document: ReportDocument, view: ReportView) -> List[DocSection]:
    """
    The sections a view renders, in order.
    """

    sections = [section for section in document.sections if section.included]

    if view == ReportView.EXECUTIVE:
        return [section for section in sections if SectionKind(section.kind) in EXECUTIVE_KINDS]

    return sections


def numbers(document: ReportDocument) -> Dict[int, str]:
    """
    `F-01`... by finding section id, over included finding sections.
    """

    found = [section.id for section in document.sections if section.included and section.kind == SectionKind.FINDING.value]

    return {section_id: number(index) for index, section_id in enumerate(found, start=1)}


def front_matter(document: ReportDocument) -> str:
    """
    YAML front matter; strings are JSON-quoted (valid YAML scalars).
    """

    lines = ['---', f'title: {json.dumps(document.title, ensure_ascii=False)}', f'template: {document.template}', f'status: {document.status}']

    for key, _ in META_FIELDS:
        if document.meta.get(key):
            lines.append(f'{key}: {json.dumps(str(document.meta[key]), ensure_ascii=False)}')

    if document.generated_at:
        lines.append(f'generated: {document.generated_at}')

    if document.snapshot is not None:
        lines.append(f'snapshot: {document.snapshot}')

    lines.append('---')

    return '\n'.join(lines)


def header(document: ReportDocument) -> str:
    """
    The title and the metadata lines under it.
    """

    lines = [f'**{label}:** {str(document.meta[key]).strip()}' for key, label in META_FIELDS if document.meta.get(key)]
    org = (document.branding.get('org_name') or '').strip()
    parts = [f'# {document.title}']

    if org:
        parts.append(f'_{org}_')

    if lines:
        parts.append('  \n'.join(lines))

    return '\n\n'.join(parts)


def provenance(document: ReportDocument) -> str:
    """
    Where the evidence of each finding is kept in the workstation, for
    the findings that have any.
    """

    refs = numbers(document)
    rows = []

    for section in document.sections:
        if section.id not in refs or section.finding is None or not section.evidence:
            continue

        flows = ', '.join(str(item.flow_id) for item in section.evidence)
        state = '' if section.finding.exists else ' (removed)'

        rows.append(f'| {refs[section.id]} | {section.title.replace("|", "/")} | finding {section.finding.id}{state} | {flows} |')

    if not rows:
        return ''

    origin = f'Rendered by Phantom at {document.generated_at}' if document.generated_at else 'Rendered by Phantom'
    frozen = f' from snapshot {document.snapshot}' if document.snapshot is not None else ''

    return '\n'.join(['#### Sources', '', '| Ref | Finding | Source | Evidence requests |', '|---|---|---|---|', *rows, '', f'{origin}{frozen}.'])


def generated(document: ReportDocument, section: DocSection) -> str:
    """
    The tables and lists a section kind adds after its body.
    """

    kind = SectionKind(section.kind)

    if kind == SectionKind.FINDINGS:
        return '\n\n'.join(part for part in (counts_line(document.findings), findings_table(document.findings)) if part)

    if kind == SectionKind.REMEDIATION:
        return fixes_table(document.findings)

    if kind == SectionKind.RETEST:
        return retest_table(document.findings)

    if kind == SectionKind.APPENDIX:
        return provenance(document)

    if kind == SectionKind.EVIDENCE:
        refs = numbers(document)
        blocks = [
            f'**{refs[item.id]} · {item.title}**\n\n{evidence_list(item.evidence)}'
            for item in document.sections
            if item.id in refs and item.evidence
        ]

        return '\n\n'.join(blocks) if blocks else '_No evidence requests are attached._'

    return ''


def render_section(document: ReportDocument, section: DocSection, options: RenderOptions) -> str:
    """
    One section with its heading, as Markdown.
    """

    if section.kind == SectionKind.FINDING.value:
        return render_finding(section, numbers(document).get(section.id), document.labels, options.raw, options.exchanges)

    parts = [f'## {section.title}']
    body = as_text(section.body, document.labels, options.raw).strip()

    if body:
        parts.append(body)

    if section.note_id is not None:
        note = as_text(section.note_body, document.labels, options.raw).strip()
        parts.append(note if section.note_title is not None else f'> The embedded note no longer exists (note {section.note_id}).')

    extra = generated(document, section)

    if extra:
        parts.append(extra)

    return '\n\n'.join(parts)


def blank(document: ReportDocument, section: DocSection) -> bool:
    """
    Whether a section would be a heading with nothing under it.
    """

    return section.kind != SectionKind.FINDING.value and not section.body.strip() and section.note_id is None and not generated(document, section)


def render_markdown(document: ReportDocument, options: RenderOptions = RenderOptions()) -> str:
    """
    A whole report as Markdown.

    Args:
        document: Resolved report.
        options: View, front matter and reference handling.

    Returns:
        Markdown ending with one line break.
    """

    parts = [front_matter(document)] if options.front_matter else []
    parts.append(header(document))
    sections = [section for section in visible(document, options.view) if not blank(document, section)]
    first_finding = True

    for section in sections:
        if section.kind == SectionKind.FINDING.value and first_finding:
            parts.append('## Detailed findings')
            first_finding = False

        parts.append(render_section(document, section, options))

    footer = (document.branding.get('footer') or '').strip()

    if footer:
        parts.append(f'---\n\n_{" ".join(footer.split())}_')

    return '\n\n'.join(parts).rstrip('\n') + '\n'
