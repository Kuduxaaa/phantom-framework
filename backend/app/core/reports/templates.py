"""
The built-in report templates.

| Template | For |
|---|---|
| `bug_bounty` | A program's triage team: summary, severity, asset, steps, impact, remediation, references |
| `pentest` | A client engagement: executive summary, scope, methodology, findings, limitations, appendix |
| `executive` | Management: summary, risk overview, business impact, recommendations |
| `custom` | A blank report with a summary and a findings table |

A template only decides how a report starts; every section can be
renamed, rewritten, excluded, reordered or added afterwards. Organisation
branding (name, accent colour, footer) is the report's, not the
template's.
"""

from typing import Dict

from app.core.reports.kinds import ReportTemplate, ReportView, SectionKind
from app.core.reports.spec import SectionSpec, TemplateSpec
from app.core.reports.starters_bounty import BUG_BOUNTY
from app.core.reports.starters_pentest import PENTEST


EXECUTIVE = TemplateSpec(
    name          = ReportTemplate.EXECUTIVE,
    title         = 'Security assessment summary',
    description   = 'A short report for management: summary, risk overview with severity tables, business impact and recommendations.',
    audience      = ReportView.EXECUTIVE,
    required_meta = ('client', 'version'),
    sections      = (
        SectionSpec(
            SectionKind.SUMMARY,
            'Summary',
            hint     = 'The overall risk in plain language: what was assessed, what was found, and what should happen next.',
            required = True,
        ),
        SectionSpec(
            SectionKind.FINDINGS,
            'Risk overview',
            'Findings by severity. Critical and high findings need action before the next release.\n',
            required = True,
        ),
        SectionSpec(SectionKind.IMPACT, 'Business impact', hint='What the most severe findings would mean for customers, revenue and compliance.'),
        SectionSpec(SectionKind.REMEDIATION, 'Recommendations', hint='The few changes that reduce risk the most, in order.'),
    ),
)

CUSTOM = TemplateSpec(
    name          = ReportTemplate.CUSTOM,
    title         = 'Report',
    description   = 'A blank report with a summary and a findings table; add the sections you need.',
    audience      = ReportView.TECHNICAL,
    required_meta = ('version',),
    sections      = (
        SectionSpec(SectionKind.SUMMARY, 'Summary'),
        SectionSpec(SectionKind.FINDINGS, 'Findings'),
    ),
)

TEMPLATES: Dict[ReportTemplate, TemplateSpec] = {
    ReportTemplate.BUG_BOUNTY: BUG_BOUNTY,
    ReportTemplate.PENTEST:    PENTEST,
    ReportTemplate.EXECUTIVE:  EXECUTIVE,
    ReportTemplate.CUSTOM:     CUSTOM,
}


def template_of(name: str) -> TemplateSpec:
    """
    The spec of a stored template value; unknown values read as custom.
    """

    try:
        return TEMPLATES[ReportTemplate(name)]

    except ValueError:
        return CUSTOM
