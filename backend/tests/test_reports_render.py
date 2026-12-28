"""
Report rendering tests on the pure core: Markdown in both views,
references made readable, finding sections, the safe HTML converter
(escaping, links, XSS vectors), the page, and the templates.
"""

import re

from dataclasses import replace

import pytest

from app.core.reports import DocSection, EvidenceData, FindingData, RenderOptions, ReportDocument, ReportView, render_html, render_markdown
from app.core.reports.html_blocks import markdown_to_html
from app.core.reports.html_style import DEFAULT_ACCENT, stylesheet
from app.core.reports.severity import fixes_table
from app.core.reports.templates import TEMPLATES


def document(**changes) -> ReportDocument:
    """
    A small resolved report: summary, findings table, one finding with
    evidence, a methodology section and an appendix.
    """

    finding = FindingData(
        id           = 3,
        title        = 'Stored XSS',
        severity     = 'high',
        status       = 'validated',
        cvss_score   = '8.1',
        cwe_id       = 'CWE-79',
        cve_id       = 'CVE-2024-12345',
        affected_url = 'https://app.test/c',
        description  = 'Rendered raw, see [[flow:9]].',
        poc          = 'POST /c HTTP/1.1\nHost: app.test\n\nbody=<script>alert(1)</script>',
        remediation  = 'Encode output.',
    )
    sections = [
        DocSection(1, 'summary', 'Summary', 'Overall **good**; see [[finding:3|the XSS]].'),
        DocSection(2, 'findings', 'Findings', ''),
        DocSection(3, 'finding', 'Stored XSS', 'Impact text.', finding=finding, evidence=[EvidenceData(9, method='POST', url='https://app.test/c', status_code=200, source='proxy', captured_at='2026-11-01T10:00:00+00:00')]),
        DocSection(4, 'methodology', 'Methodology', 'We tested.'),
        DocSection(5, 'appendix', 'Appendix', ''),
        DocSection(6, 'custom', 'Hidden', 'Never shown.', included=False),
    ]
    values = {
        'title':    'Report <One>',
        'template': 'pentest',
        'status':   'draft',
        'meta':     {'client': 'ACME', 'version': '2.0'},
        'branding': {'org_name': 'Kuro', 'footer': 'Confidential', 'accent_color': '#336699'},
        'sections': sections,
        'labels':   {'flow:9': 'POST app.test/c', 'finding:3': 'Stored XSS'},
        **changes,
    }

    return ReportDocument(**values)


def test_technical_markdown_holds_every_included_section() -> None:
    """
    Front matter, header, tables, the numbered finding with its fields,
    steps as a code block, evidence with provenance, references, the
    sources table and the footer; excluded sections are left out.
    """

    text = render_markdown(document())

    assert text.startswith('---\ntitle: "Report <One>"\ntemplate: pentest\nstatus: draft\nclient: "ACME"\nversion: "2.0"\n')
    assert '**Client:** ACME' in text and '**1 finding:** 1 high.' in text and '| F-01 | Stored XSS | High | 8.1 | https://app.test/c |' in text
    assert '## Detailed findings\n\n### F-01 · Stored XSS' in text and '```http\nPOST /c HTTP/1.1' in text
    assert 'see the XSS.' in text and 'see POST app.test/c.' in text and '[[' not in text
    assert '- `POST https://app.test/c` → 200, captured 2026-11-01T10:00:00+00:00 (proxy, request 9)' in text
    assert '[CWE-79](https://cwe.mitre.org/data/definitions/79.html)' in text and 'CVERecord?id=CVE-2024-12345' in text
    assert '| F-01 | Stored XSS | finding 3 | 9 |' in text and text.rstrip().endswith('_Confidential_')
    assert 'Never shown' not in text


def test_executive_view_keeps_summary_and_tables_only() -> None:
    """
    The executive view drops methodology, findings detail and appendix.
    """

    text = render_markdown(document(), RenderOptions(view=ReportView.EXECUTIVE, front_matter=False))

    assert '## Summary' in text and '**1 finding:** 1 high.' in text and not text.startswith('---')
    assert 'Methodology' not in text and 'Detailed findings' not in text and 'Sources' not in text


def test_a_firm_finding_carries_no_confidence_line() -> None:
    assert 'Confidence' not in render_markdown(document())


def test_a_tentative_finding_is_marked_not_independently_proven() -> None:
    base = document()
    sections = [replace(section, finding=replace(section.finding, confidence='tentative')) if section.id == 3 else section for section in base.sections]

    text = render_markdown(replace(base, sections=sections))

    assert '**Confidence:** Tentative — a suspected lead' in text and 'not independently proven' in text


def test_raw_keeps_reference_syntax_and_missing_objects_are_marked() -> None:
    """
    `raw` keeps `[[kind:id]]`; a missing object reads as removed.
    """

    raw = render_markdown(document(), RenderOptions(raw=True))
    gone = render_markdown(document(labels={}))

    assert '[[finding:3|the XSS]]' in raw and '[[flow:9]]' in raw
    assert 'see (removed flow).' in gone


@pytest.mark.parametrize('markdown, forbidden', [
    ('<script>alert(1)</script>', '<script'),
    ('<img src=x onerror=alert(1)>', '<img'),
    ('[click](javascript:alert(1))', 'href="javascript'),
    ('[click](JaVaScRiPt:alert(1))', 'href="JaVa'),
    ('[x](data:text/html;base64,PHNjcmlwdD4=)', 'href="data'),
    ('<a href="https://x.test">x</a>', '<a href="https://x.test">'),
    ('[x](https://ok.test" onmouseover="alert(1))', ' onmouseover="'),
    ('`<b>code</b>`', '<b>'),
    ('```html\n<iframe src=//evil></iframe>\n```', '<iframe'),
    ('| <svg onload=alert(1)> | b |\n|---|---|\n| c | d |', '<svg'),
])
def test_html_never_passes_markup_through(markdown: str, forbidden: str) -> None:
    """
    Raw HTML is escaped everywhere, and only http(s) and mailto URLs
    become links.
    """

    assert forbidden not in markdown_to_html(markdown)


def test_html_converter_renders_the_subset() -> None:
    """
    Headings, emphasis, safe links, lists with tasks and nesting, tables
    with alignment, quotes, code with a language and rules.
    """

    source = '\n'.join([
        '## Title', '', 'A **bold** and _soft_ [link](https://ok.test/a?b=1&c=2) <https://auto.test>.', '',
        '- [x] done', '- [ ] todo', '  1. nested', '', '> quoted', '', '| a | b |', '|:-:|--:|', '| 1 | 2 |', '',
        '```py', 'print(1)', '```', '', '---',
    ])
    html = markdown_to_html(source)

    assert '<h2>Title</h2>' in html and '<strong>bold</strong>' in html and '<em>soft</em>' in html
    assert '<a href="https://ok.test/a?b=1&amp;c=2" rel="noopener noreferrer nofollow" target="_blank">link</a>' in html
    assert 'href="https://auto.test"' in html and '&#9745;</span> done' in html and '<ol><li>nested</li></ol>' in html
    assert '<blockquote><p>quoted</p></blockquote>' in html and '<th style="text-align:center">a</th>' in html
    assert '<td style="text-align:right">2</td>' in html and '<pre><code class="language-py">print(1)</code></pre>' in html
    assert html.rstrip().endswith('<hr>')


def test_page_is_standalone_branded_and_printable() -> None:
    """
    The page escapes the title, carries a no-script CSP, the branding,
    page breaks between findings and a severity class per finding; a bad
    accent colour falls back to the default.
    """

    page = render_html(document())
    hostile = render_html(document(branding={'accent_color': 'red;}body{display:none', 'org_name': '<b>Org</b>'}))

    assert page.startswith('<!doctype html>') and "default-src 'none'" in page and '<script' not in page
    assert '<title>Report &lt;One&gt;</title>' in page and '--accent: #336699' in page
    assert 'class="section kind-finding sev-high"' in page and '.kind-finding { break-before: page; }' in page
    assert '<footer class="page-footer">Confidential</footer>' in page and 'Never shown' not in page
    assert f'--accent: {DEFAULT_ACCENT}' in hostile and 'display:none' not in hostile and '&lt;b&gt;Org&lt;/b&gt;' in hostile
    assert stylesheet('#ABCDEF').count('#ABCDEF') == 1
    assert not re.search(r'<(script|iframe|object|embed|form)', page)


def test_templates_are_complete_starters() -> None:
    """
    Every template has a summary and a findings section; the pentest
    scope starter carries the scope mark; required kinds are the ones the
    owner's report outline names.
    """

    for spec in TEMPLATES.values():
        kinds = [section.kind.value for section in spec.sections]

        assert 'summary' in kinds and 'findings' in kinds and 'version' in spec.required_meta

    pentest = TEMPLATES[next(name for name in TEMPLATES if name.value == 'pentest')]

    assert [kind.value for kind in pentest.required()] == ['summary', 'scope', 'methodology', 'findings', 'limitations']
    assert '{scope}' in pentest.starter(pentest.sections[1].kind) and 'OWASP' in pentest.starter(pentest.sections[2].kind)


def test_the_page_lays_out_what_the_markdown_says() -> None:
    """
    The page shows the details, the counts and a finding's facts as
    parts of the page, dates written out, and nothing of them twice.
    """

    page = render_html(document(meta={'client': 'ACME <b>', 'start_date': '2026-12-01', 'end_date': '2026-12-20', 'version': '2.0'}))

    assert '<dt>Client</dt><dd>ACME &lt;b&gt;</dd>' in page and '1 December 2026 – 20 December 2026' in page
    assert '<div class="is-high"><b>1</b><span>High</span></div>' in page and '1 finding:' not in page
    assert '<td><span class="badge is-high">High</span></td>' in page and '<dt>CVSS</dt><dd>8.1</dd>' in page
    assert '<strong>Severity:</strong>' not in page and page.count('>Stored XSS</h3>') == 1
    assert '<dt>Confidence</dt>' not in page


def test_the_page_also_marks_a_tentative_finding() -> None:
    base = document()
    sections = [replace(section, finding=replace(section.finding, confidence='tentative')) if section.id == 3 else section for section in base.sections]

    page = render_html(replace(base, sections=sections))

    assert '<dt>Confidence</dt><dd>Tentative — a suspected lead, not independently proven</dd>' in page


def test_fixes_are_listed_most_severe_first() -> None:
    """
    The remediation section lists open findings with the first sentence
    of their fix; settled findings and a single finding need no table.
    """

    low = FindingData(id=1, title='Verbose errors', severity='low', remediation='Hide details. Log them.')
    high = FindingData(id=2, title='SQL injection', severity='high', remediation='Bind parameters.\nThen test.')
    fixed = FindingData(id=3, title='Old', severity='critical', status='resolved', remediation='Done.')
    table = fixes_table([low, high, fixed])

    assert table.splitlines()[2:] == ['| F-02 | SQL injection | High | Bind parameters. |', '| F-01 | Verbose errors | Low | Hide details. |']
    assert fixes_table([low, fixed]) == ''
