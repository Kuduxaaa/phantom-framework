"""
Whether a platform report draft is ready to hand off
(`docs/guides/programs.md`): pure checks of its scope, evidence, steps,
impact, severity and secrets against the program's latest scope and
state. A blocking check that fails keeps the draft from being ready; a
warning is shown but does not.
"""

import re

from dataclasses import dataclass
from typing import Any, Dict, List, Optional

from app.core.bounty.match import matching_items
from app.core.redaction.spans import find_secrets
from app.core.scope import extract_host


MIN_STEPS = 20

MIN_IMPACT = 40

INLINE = (
    ('Bearer', re.compile(r'\bBearer\s+[A-Za-z0-9._~+/=-]{12,}')),
    ('header', re.compile(r'\b(?:Authorization|Cookie|X-Api-Key|X-Auth-Token)\s*:\s*\S{8,}', re.IGNORECASE)),
)
"""
Credentials written inside a sentence, which the redaction of whole
requests (`find_secrets`) does not look for.
"""


def secret_kinds(text: str) -> List[str]:
    """
    The kinds of credentials a report's text holds.
    """

    kinds = {span.kind for span in find_secrets(text)}
    kinds.update(kind for kind, pattern in INLINE if pattern.search(text))

    return sorted(kinds)


@dataclass(frozen=True)
class Check:
    """
    One readiness check.

    Attributes:
        id: program, submissions, scope, bounty, evidence, steps, impact,
            severity or secrets.
        ok: It passed.
        blocking: A failure keeps the draft from being ready.
        message: What was found, in words.
    """

    id:       str
    ok:       bool
    blocking: bool
    message:  str


def scope_checks(asset: str, program: Optional[Dict[str, Any]], items: List[Dict[str, Any]]) -> List[Check]:
    """
    The program's state and whether the asset is in its latest scope.
    """

    if program is None:
        return [Check('program', False, False, 'No bug bounty program is linked to this workspace, so the scope cannot be checked')]

    checks = [Check('program', True, False, f"{program['name']} on {program['provider']}")]
    submissions = program.get('submissions')

    if submissions == 'closed':
        checks.append(Check('submissions', False, True, 'The program is closed to submissions'))
    elif submissions == 'paused':
        checks.append(Check('submissions', False, False, 'The program has paused submissions'))
    else:
        checks.append(Check('submissions', True, False, 'The program accepts submissions'))

    host = extract_host(asset) if asset else ''

    if not host:
        return checks + [Check('scope', False, True, 'Name the affected asset (a URL or host)')]

    named = matching_items(items, host)
    excluded = [item for item in named if not item.get('in_scope', True)]
    included = [item for item in named if item.get('in_scope', True)]

    if excluded:
        checks.append(Check('scope', False, True, f"{host} is excluded by {excluded[0].get('identifier')}"))
    elif not included:
        checks.append(Check('scope', False, True, f"{host} is not in the program's latest scope"))
    else:
        checks.append(Check('scope', True, False, f"{host} is in scope ({included[0].get('identifier')})"))

        if all(item.get('bounty') is False for item in included):
            checks.append(Check('bounty', False, False, f'{host} is in scope but not eligible for a bounty'))

    return checks


def content_checks(draft: Dict[str, Any], requests: int, files: int) -> List[Check]:
    """
    Evidence, steps, impact, severity and secrets of the draft itself.
    """

    steps = (draft.get('steps') or '').strip()
    impact = (draft.get('impact') or '').strip()
    text = '\n'.join(str(draft.get(field) or '') for field in ('title', 'summary', 'steps', 'impact'))
    secrets = secret_kinds(text)

    return [
        Check('evidence', requests + files > 0, True,
              f'{requests} request{"s" if requests != 1 else ""} and {files} file{"s" if files != 1 else ""} attached' if requests + files else 'Link a request or attach a file as evidence'),
        Check('steps', len(steps) >= MIN_STEPS, True, 'Steps to reproduce are written' if len(steps) >= MIN_STEPS else 'Write the steps to reproduce'),
        Check('impact', len(impact) >= MIN_IMPACT, True, 'The impact is explained' if len(impact) >= MIN_IMPACT else 'Explain the impact (who is affected and how)'),
        Check('severity', bool(draft.get('severity')), True, f"Severity {draft.get('severity')}" if draft.get('severity') else 'Choose a severity'),
        Check('secrets', not secrets, True, 'No credentials in the text' if not secrets else f"Credentials appear in the text ({', '.join(secrets)}); replace them before sharing"),
    ]


def readiness(draft: Dict[str, Any], program: Optional[Dict[str, Any]], items: List[Dict[str, Any]], requests: int, files: int) -> List[Check]:
    """
    Every check of a draft, scope first.
    """

    return scope_checks(str(draft.get('asset') or ''), program, items) + content_checks(draft, requests, files)


def ready(checks: List[Check]) -> bool:
    """
    No blocking check failed.
    """

    return all(check.ok or not check.blocking for check in checks)
