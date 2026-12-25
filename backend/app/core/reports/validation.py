"""
Checks a report must pass before it is exported or made final.

Errors block an export (`409` unless forced) and finalising; warnings
are shown but never block. Each issue names the section it concerns.

| Code | Level | When |
|---|---|---|
| `missing_section` / `excluded_section` / `empty_section` | error | A section the template requires is absent, excluded or blank |
| `missing_metadata` | error | A metadata field the template requires is empty (version always) |
| `no_findings` | error (bug bounty) / warning | No finding section is included |
| `missing_finding` | error | A finding section's finding was deleted |
| `rejected_finding` | error | A finding is marked false positive or duplicate |
| `unvalidated_finding` | warning | A finding is still new or in triage |
| `duplicate_finding` | warning | One finding has two sections |
| `no_evidence` | warning | A finding has no evidence requests, files or steps |
| `missing_evidence` | error | An evidence request was deleted from history |
| `missing_note` | error | An embedded note was deleted |
| `broken_reference` | error | A `[[kind:id]]` names an object that is gone |
| `unknown_number` | warning | The text names a finding number (`F-09`) the report does not have |
| `outside_scope` | warning | A finding's address is outside the workspace's scope |
| `secrets` | warning, error when exports reveal | Credentials found in the rendered text |
| `starter_text` | warning | A written section still holds the template's text |
| `open_comments` | warning | Reviewer comments are unresolved |
"""

import re

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from app.core.findings.cvss import severity_of
from app.core.redaction.spans import find_secrets
from app.core.reports.document import DocSection, ReportDocument
from app.core.reports.kinds import SectionKind
from app.core.reports.markdown import RenderOptions, header, render_section
from app.core.reports.references import broken
from app.core.reports.spec import TemplateSpec
from app.core.scope import ScopePolicy


GENERATED = frozenset({SectionKind.FINDINGS.value, SectionKind.RETEST.value, SectionKind.APPENDIX.value, SectionKind.EVIDENCE.value})
"""
Kinds that render generated tables, so they are never blank.
"""

UNVALIDATED = frozenset({'new', 'triaging'})

NUMBERED = re.compile(r'(?<![\w-])F-(\d{1,4})\b')

REJECTED = frozenset({'false_positive', 'duplicate'})


@dataclass(frozen=True)
class Issue:
    """
    One problem found.

    Attributes:
        level: `error` or `warning`.
        code: Stable code from the table above.
        message: What is wrong, for a person.
        section_id: The section concerned, if any.
        details: Machine-readable specifics.
    """

    level:      str
    code:       str
    message:    str
    section_id: Optional[int] = None
    details:    Dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class Validation:
    """
    The result of checking a report.
    """

    errors:   List[Issue]
    warnings: List[Issue]

    @property
    def ok(self) -> bool:
        """
        No blocking error.
        """

        return not self.errors


def section_checks(document: ReportDocument, spec: TemplateSpec, issues: List[Issue]) -> None:
    """
    Required sections present, included and written; starter text left.
    """

    by_kind: Dict[str, List[DocSection]] = {}

    for section in document.sections:
        by_kind.setdefault(section.kind, []).append(section)

    for kind in spec.required():
        found = by_kind.get(kind.value, [])
        included = [section for section in found if section.included]

        if not found:
            issues.append(Issue('error', 'missing_section', f'The {kind.value} section is required by this template', details={'kind': kind.value}))

        elif not included:
            issues.append(Issue('error', 'excluded_section', f'The {kind.value} section is required but excluded', found[0].id, {'kind': kind.value}))

        elif kind.value not in GENERATED and not any(section.body.strip() or section.note_body.strip() for section in included):
            issues.append(Issue('error', 'empty_section', f'"{included[0].title}" is empty', included[0].id, {'kind': kind.value}))

    for section in document.sections:
        starter = spec.starter(SectionKind(section.kind)).strip()

        if section.included and section.kind not in GENERATED and starter and section.body.strip() == starter:
            issues.append(Issue('warning', 'starter_text', f'"{section.title}" still holds the template text', section.id))


def rating(score: Optional[str]) -> Optional[str]:
    """
    The severity a CVSS score stands for, None without a readable score.
    """

    try:
        return severity_of(float(score)).lower() if score else None

    except ValueError:
        return None


def finding_checks(document: ReportDocument, spec: TemplateSpec, issues: List[Issue]) -> None:
    """
    Findings present, existing, validated, unique and evidenced.
    """

    sections = [section for section in document.sections if section.included and section.kind == SectionKind.FINDING.value]
    seen: Dict[int, int] = {}

    if not sections:
        level = 'error' if spec.name.value == 'bug_bounty' else 'warning'
        issues.append(Issue(level, 'no_findings', 'No finding is included in this report'))

    for section in sections:
        finding = section.finding

        if finding is None or not finding.exists:
            issues.append(Issue('error', 'missing_finding', f'The finding of "{section.title}" no longer exists', section.id, {'finding_id': finding.id if finding else None}))

            continue

        if finding.id in seen:
            issues.append(Issue('warning', 'duplicate_finding', f'"{finding.title}" appears twice', section.id, {'finding_id': finding.id}))

        seen[finding.id] = section.id

        if finding.status in REJECTED:
            issues.append(Issue('error', 'rejected_finding', f'"{finding.title}" is marked {finding.status.replace("_", " ")}', section.id, {'status': finding.status}))

        elif finding.status in UNVALIDATED:
            issues.append(Issue('warning', 'unvalidated_finding', f'"{finding.title}" is not validated yet ({finding.status})', section.id, {'status': finding.status}))

        rated = rating(finding.cvss_score)

        if rated is not None and rated != finding.severity.lower():
            issues.append(Issue('warning', 'severity_mismatch', f'"{finding.title}" is rated {finding.severity.lower()}, but its CVSS score {finding.cvss_score} is {rated}', section.id, {'severity': finding.severity, 'cvss_score': finding.cvss_score}))

        if not section.evidence and not section.files and not (finding.poc or '').strip() and not finding.matches:
            issues.append(Issue('warning', 'no_evidence', f'"{finding.title}" has no evidence requests, files or steps to reproduce', section.id))


def scope_checks(document: ReportDocument, issues: List[Issue]) -> None:
    """
    Findings at an address the agreed scope leaves out: the report would
    say it was not tested.
    """

    if not document.scope.get('in'):
        return

    policy = ScopePolicy.from_rules(document.scope)

    for section in document.sections:
        address = section.finding.affected_url if section.included and section.finding else None

        if address and '://' in address and not policy.allows(address):
            issues.append(Issue('warning', 'outside_scope', f'"{section.finding.title}" is at {address}, which is outside the scope this report names', section.id, {'affected_url': address}))


def number_checks(document: ReportDocument, issues: List[Issue]) -> None:
    """
    Finding numbers in written text that no finding of the report has.
    """

    total = sum(1 for section in document.sections if section.included and section.kind == SectionKind.FINDING.value)

    if not total:
        return

    for section in document.sections:
        if not section.included or section.kind == SectionKind.FINDING.value:
            continue

        unknown = sorted({match for match in NUMBERED.findall(section.body) if not 1 <= int(match) <= total})

        if unknown:
            names = ', '.join(f'F-{number}' for number in unknown)
            issues.append(Issue('warning', 'unknown_number', f'"{section.title}" names {names}, but the report has {total} finding{"" if total == 1 else "s"}', section.id, {'numbers': unknown}))


def reference_checks(document: ReportDocument, issues: List[Issue]) -> None:
    """
    Evidence requests, embedded notes and `[[kind:id]]` references that
    point at deleted objects.
    """

    for section in document.sections:
        if not section.included:
            continue

        gone = [item.flow_id for item in section.evidence if not item.exists]

        if gone:
            issues.append(Issue('error', 'missing_evidence', f'Evidence requests of "{section.title}" were deleted', section.id, {'flow_ids': gone}))

        if section.note_id is not None and section.note_title is None:
            issues.append(Issue('error', 'missing_note', f'The note embedded in "{section.title}" was deleted', section.id, {'note_id': section.note_id}))

    included = {section.id for section in document.sections if section.included}

    for section_id, key in broken(document):
        if section_id in included:
            issues.append(Issue('error', 'broken_reference', f'[[{key}]] points at an object that no longer exists', section_id, {'reference': key}))


def secret_checks(document: ReportDocument, reveals: bool, issues: List[Issue]) -> None:
    """
    Credentials in the rendered text, counted per section. The requests
    shown as evidence nearly always carry a session, so they count only
    when exports keep them.
    """

    options = RenderOptions(front_matter=False, exchanges=reveals)
    places = [(None, 'Title and metadata', header(document))]
    places += [(section.id, section.title, render_section(document, section, options)) for section in document.sections if section.included]
    found = []

    for section_id, title, text in places:
        spans = find_secrets(text)

        if spans:
            found.append({'section_id': section_id, 'title': title, 'count': len(spans), 'kinds': sorted({span.kind for span in spans})})

    if not found:
        return

    total = sum(item['count'] for item in found)
    level = 'error' if reveals else 'warning'
    action = 'exports include them as written' if reveals else 'exports mask them under the redaction policy'

    issues.append(Issue(level, 'secrets', f'{"A credential is" if total == 1 else f"{total} credentials are"} in the report; {action}', details={'count': total, 'sections': found}))


def validate(document: ReportDocument, spec: TemplateSpec, open_comments: int = 0, reveals: bool = False) -> Validation:
    """
    Check a report.

    Args:
        document: The report, resolved now.
        spec: Its template.
        open_comments: Unresolved reviewer comments.
        reveals: Exports keep credentials (export policy `reveal`).

    Returns:
        Errors and warnings.
    """

    issues: List[Issue] = []

    section_checks(document, spec, issues)

    missing = [name for name in spec.required_meta if not str(document.meta.get(name) or '').strip()]

    if missing:
        issues.append(Issue('error', 'missing_metadata', 'Report details are missing: ' + ', '.join(name.replace('_', ' ') for name in missing), details={'fields': missing}))

    finding_checks(document, spec, issues)
    scope_checks(document, issues)
    number_checks(document, issues)
    reference_checks(document, issues)
    secret_checks(document, reveals, issues)

    if open_comments:
        issues.append(Issue('warning', 'open_comments', f'{open_comments} reviewer comment(s) are unresolved', details={'count': open_comments}))

    return Validation([item for item in issues if item.level == 'error'], [item for item in issues if item.level == 'warning'])
