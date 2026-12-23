"""
A resolved report as one standalone, printable HTML page.

Every section is rendered to Markdown exactly as the Markdown export
renders it (`app.core.reports.markdown`) and converted with the safe
subset converter, so the two formats never disagree. The page carries a
Content-Security-Policy that allows no script, frame, font or remote
resource at all, links only to http(s) and mailto URLs, and prints
cleanly: each finding starts a new page and the branding footer repeats
on every page. PDF is the browser printing this page.
"""

from typing import List

from app.core.reports.document import ReportDocument
from app.core.reports.html_blocks import markdown_to_html
from app.core.reports.html_inline import escape
from app.core.reports.html_style import stylesheet
from app.core.reports.kinds import SectionKind
from app.core.reports.markdown import RenderOptions, blank, header, render_section, visible


CSP = "default-src 'none'; style-src 'unsafe-inline'; img-src data:; base-uri 'none'; form-action 'none'"


def section_html(document: ReportDocument, options: RenderOptions) -> List[str]:
    """
    The `<section>` of every visible section.
    """

    blocks = []
    first_finding = True

    for section in visible(document, options.view):
        if blank(document, section):
            continue

        css = f'section kind-{section.kind}'

        if section.kind == SectionKind.FINDING.value:
            severity = section.finding.severity if section.finding and section.finding.exists else 'info'
            css += f' sev-{severity}'

            if first_finding:
                blocks.append('<h2 class="findings-heading">Detailed findings</h2>')
                first_finding = False

        content = markdown_to_html(render_section(document, section, options))
        blocks.append(f'<section class="{escape(css)}" data-section="{section.id}">\n{content}\n</section>')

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

    org = escape((document.branding.get('org_name') or '').strip())
    version = escape(str(document.meta.get('version') or '').strip())
    status = escape(document.status.replace('_', ' '))
    stamp = f'{status} · v{version}' if version else status
    footer = escape(' '.join((document.branding.get('footer') or '').split()))
    cover = markdown_to_html(header(document))
    body = '\n'.join(section_html(document, options))
    view = escape(options.view.value)

    footer_html = f'<footer class="page-footer">{footer}</footer>' if footer else ''

    return (
        '<!doctype html>\n'
        '<html lang="en">\n<head>\n<meta charset="utf-8">\n'
        f'<meta http-equiv="Content-Security-Policy" content="{CSP}">\n'
        '<meta name="viewport" content="width=device-width, initial-scale=1">\n'
        '<meta name="referrer" content="no-referrer">\n'
        f'<title>{escape(document.title)}</title>\n'
        f'<style>{stylesheet(document.branding.get("accent_color") or "")}</style>\n'
        '</head>\n'
        f'<body class="view-{view}">\n'
        f'<header class="brand"><span class="org">{org}</span><span class="stamp">{stamp}</span></header>\n'
        f'<main>\n<div class="cover">\n{cover}\n</div>\n{body}\n</main>\n'
        f'{footer_html}\n'
        '</body>\n</html>\n'
    )
