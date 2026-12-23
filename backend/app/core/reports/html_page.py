"""
A resolved report as one standalone, printable HTML page.

The text of every section is rendered to Markdown exactly as the
Markdown export renders it (`app.core.reports.markdown`) and converted
with the safe subset converter, so the two formats never disagree. The
cover, the contents, the severity counts and the head of each finding
are laid out from the same data (`app.core.reports.html_parts`). The
page carries a Content-Security-Policy that allows no script, frame,
font or remote resource at all, links only inside itself and to http(s)
and mailto URLs, and prints cleanly: each finding starts a new page and
the branding footer repeats on every page. PDF is the browser printing
this page.
"""

from typing import List

from app.core.reports.document import DocSection, ReportDocument
from app.core.reports.html_blocks import markdown_to_html
from app.core.reports.html_inline import escape
from app.core.reports.html_parts import contents, cover, dressed, finding_head
from app.core.reports.html_style import stylesheet
from app.core.reports.kinds import SectionKind
from app.core.reports.markdown import RenderOptions, blank, numbers, render_section, visible
from app.core.reports.markdown_finding import render_finding


CSP = "default-src 'none'; style-src 'unsafe-inline'; img-src data:; base-uri 'none'; form-action 'none'"

TABLES = frozenset({SectionKind.FINDINGS.value, SectionKind.RETEST.value, SectionKind.REMEDIATION.value})
"""
Kinds whose generated tables name severities.
"""


def finding_html(document: ReportDocument, section: DocSection, number: str, options: RenderOptions) -> str:
    """
    A finding: its laid out head, then its text as the Markdown has it.
    """

    text = render_finding(section, None, document.labels, options.raw, options.exchanges, headed=False)

    return finding_head(section, number) + '\n' + dressed(markdown_to_html(text), document.findings, False)


def section_html(document: ReportDocument, sections: List[DocSection], options: RenderOptions) -> List[str]:
    """
    The `<section>` of every section to show.
    """

    blocks = []
    refs = numbers(document)
    first_finding = True

    for section in sections:
        css = f'section kind-{section.kind}'

        if section.kind == SectionKind.FINDING.value:
            severity = section.finding.severity if section.finding and section.finding.exists else 'info'
            css += f' sev-{severity}'

            if first_finding:
                blocks.append('<h2 class="findings-heading">Detailed findings</h2>')
                first_finding = False

            content = finding_html(document, section, refs.get(section.id, ''), options)

        else:
            content = dressed(markdown_to_html(render_section(document, section, options)), document.findings, section.kind in TABLES)

        blocks.append(f'<section class="{escape(css)}" id="s{section.id}" data-section="{section.id}">\n{content}\n</section>')

    return blocks


def render_html(document: ReportDocument, options: RenderOptions = RenderOptions()) -> str:
    """
    A whole report as a standalone HTML page.

    Args:
        document: Resolved report.
        options: View and reference handling (front matter is not used).

    Returns:
        HTML text.
    """

    sections = [section for section in visible(document, options.view) if not blank(document, section)]
    footer = escape(' '.join((document.branding.get('footer') or '').split()))
    footer_html = f'<footer class="page-footer">{footer}</footer>' if footer else ''
    body = '\n'.join(section_html(document, sections, options))

    return (
        '<!doctype html>\n'
        '<html lang="en">\n<head>\n<meta charset="utf-8">\n'
        f'<meta http-equiv="Content-Security-Policy" content="{CSP}">\n'
        '<meta name="viewport" content="width=device-width, initial-scale=1">\n'
        '<meta name="referrer" content="no-referrer">\n'
        f'<title>{escape(document.title)}</title>\n'
        f'<style>{stylesheet(document.branding.get("accent_color") or "")}</style>\n'
        '</head>\n'
        f'<body class="view-{escape(options.view.value)}">\n'
        f'<main>\n{cover(document)}\n{contents(sections, numbers(document))}\n{body}\n</main>\n'
        f'{footer_html}\n'
        '</body>\n</html>\n'
    )
