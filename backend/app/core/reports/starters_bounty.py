"""
The bug bounty template: one or a few findings written for a program's
triage team.

Triagers read dozens of reports a day. The template puts what they need
first (what, where, how bad), then exact reproduction steps, then impact
argued concretely, then a fix. Each finding section shows the finding's
severity, asset, description, steps (PoC), remediation, evidence
requests and CWE / CVE references live; its body adds the impact and
notes only the researcher can write.
"""

from app.core.reports.kinds import ReportTemplate, ReportView, SectionKind
from app.core.reports.spec import SectionSpec, TemplateSpec


SUMMARY_HINT = 'What the vulnerability is, where it is and what an attacker gains, in two or three sentences a triager can read at a glance.'

SEVERITY = """\
Severity follows the program's rating guidance. Where a CVSS score is given, the vector is in the finding below; the rating reflects the impact demonstrated, not the worst case imaginable.
"""

IMPACT_HINT = 'What a real attacker could do: who can be attacked, what is exposed or changed, and what has to be true first. Claim only what you demonstrated.'

REMEDIATION_HINT = 'The fix at its root (validation, encoding, an authorization check on the server) rather than a filter for the payload you used.'

REFERENCES = """\
- [OWASP Top 10](https://owasp.org/www-project-top-ten/)
- [OWASP Web Security Testing Guide](https://owasp.org/www-project-web-security-testing-guide/)
- [MITRE CWE](https://cwe.mitre.org/)
"""

FINDING_HINT = 'What this issue lets an attacker do, and anything that makes it quicker to reproduce: accounts used, timing, rate limits.'


BUG_BOUNTY = TemplateSpec(
    name          = ReportTemplate.BUG_BOUNTY,
    title         = 'Vulnerability report',
    description   = 'A report for a bug bounty program: summary, severity, asset, steps to reproduce, impact, remediation and references.',
    audience      = ReportView.TECHNICAL,
    finding_hint  = FINDING_HINT,
    required_meta = ('program', 'version'),
    sections      = (
        SectionSpec(SectionKind.SUMMARY, 'Summary', hint=SUMMARY_HINT, required=True),
        SectionSpec(SectionKind.FINDINGS, 'Severity', SEVERITY, required=True),
        SectionSpec(SectionKind.IMPACT, 'Impact', hint=IMPACT_HINT, required=True),
        SectionSpec(SectionKind.REMEDIATION, 'Remediation', hint=REMEDIATION_HINT),
        SectionSpec(SectionKind.APPENDIX, 'References', REFERENCES),
    ),
)
