"""
Issue trackers a finding can become a ticket in (`docs/guides/trackers.md`).

Each adapter turns a reviewed ticket (title, body, labels) into the one
request its service documents, and reads back the issue's key, URL and
open or closed state:

- GitHub: `POST /repos/{owner}/{repo}/issues`, bearer token.
- GitLab: `POST /api/v4/projects/{project}/issues`, `PRIVATE-TOKEN`.
- Jira (Cloud and Data Center): `POST /rest/api/2/issue` in a project
  with an issue type, basic authentication with an email and API token.
- Linear: the GraphQL `issueCreate` mutation in a team, API key.
- DefectDojo: `POST /api/v2/findings/` in a test (the project is the
  test ID, the issue type its test type ID), with the finding's
  severity, `Token` authentication; the state is read back from
  `GET /api/v2/findings/{id}/` (mitigated or inactive is closed).

The adapters build requests and parse answers only; sending goes through
the egress guard in the service.
"""

import base64

from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import quote


KINDS = ('github', 'gitlab', 'jira', 'linear', 'defectdojo')

DOJO_SEVERITY = {'critical': ('Critical', 'S0'), 'high': ('High', 'S1'), 'medium': ('Medium', 'S2'), 'low': ('Low', 'S3'), 'info': ('Info', 'S4')}

DEFAULT_BASES = {
    'github': 'https://api.github.com',
    'gitlab': 'https://gitlab.com',
    'linear': 'https://api.linear.app',
}


@dataclass(frozen=True)
class Ticket:
    """
    What the user reviewed and confirmed.
    """

    title:    str
    body:     str
    labels:   Tuple[str, ...] = ()
    severity: str = 'medium'
    cwe:      Optional[int] = None


@dataclass(frozen=True)
class Request:
    """
    One HTTP request to a tracker.
    """

    method:  str
    url:     str
    headers: Dict[str, str]
    body:    Dict[str, Any]


@dataclass(frozen=True)
class Issue:
    """
    The tracker's issue: its key, address and whether it is closed.
    """

    key:    str
    url:    str
    closed: bool = False


class TrackerError(ValueError):
    """
    The tracker answered something Phantom cannot use.
    """


def _json(headers: Dict[str, str]) -> Dict[str, str]:
    return {'Accept': 'application/json', 'Content-Type': 'application/json', 'User-Agent': 'Phantom-Trackers/1', **headers}


def create_request(kind: str, base: str, project: str, token: str, ticket: Ticket, account: Optional[str] = None, issue_type: Optional[str] = None) -> Request:
    """
    The request that creates the ticket.

    Args:
        kind: github, gitlab, jira or linear.
        base: API base URL (the instance for GitLab and Jira).
        project: owner/repo (GitHub), project id or path (GitLab),
            project key (Jira), team id (Linear).
        token: The credential.
        ticket: The reviewed ticket.
        account: Jira account email.
        issue_type: Jira issue type (default Bug).
    """

    base = base.rstrip('/')

    if kind == 'github':
        return Request('POST', f'{base}/repos/{project}/issues', _json({'Authorization': f'Bearer {token}', 'X-GitHub-Api-Version': '2022-11-28'}),
                       {'title': ticket.title, 'body': ticket.body, 'labels': list(ticket.labels)})

    if kind == 'gitlab':
        return Request('POST', f'{base}/api/v4/projects/{quote(project, safe="")}/issues', _json({'PRIVATE-TOKEN': token}),
                       {'title': ticket.title, 'description': ticket.body, 'labels': ','.join(ticket.labels)})

    if kind == 'jira':
        basic = base64.b64encode(f'{account or ""}:{token}'.encode('utf-8')).decode('ascii')
        fields: Dict[str, Any] = {'project': {'key': project}, 'summary': ticket.title, 'description': ticket.body, 'issuetype': {'name': issue_type or 'Bug'}}

        if ticket.labels:
            fields['labels'] = [label.replace(' ', '-') for label in ticket.labels]

        return Request('POST', f'{base}/rest/api/2/issue', _json({'Authorization': f'Basic {basic}'}), {'fields': fields})

    if kind == 'linear':
        query = 'mutation($input: IssueCreateInput!) { issueCreate(input: $input) { success issue { identifier url } } }'

        return Request('POST', f'{base}/graphql', _json({'Authorization': token}),
                       {'query': query, 'variables': {'input': {'teamId': project, 'title': ticket.title, 'description': ticket.body}}})

    if kind == 'defectdojo':
        if not project.isdigit() or not (issue_type or '').isdigit():
            raise TrackerError('DefectDojo needs the numeric test ID and test type ID')

        severity, numerical = DOJO_SEVERITY.get(ticket.severity, DOJO_SEVERITY['medium'])
        body = {
            'test': int(project), 'found_by': [int(issue_type)], 'title': ticket.title, 'description': ticket.body,
            'severity': severity, 'numerical_severity': numerical, 'active': True, 'verified': False,
        }

        if ticket.cwe:
            body['cwe'] = ticket.cwe

        return Request('POST', f'{base}/api/v2/findings/', _json({'Authorization': f'Token {token}'}), body)

    raise TrackerError(f'Unknown tracker {kind}')


def created_issue(kind: str, base: str, answer: Dict[str, Any]) -> Issue:
    """
    The issue a create request answered with.

    Raises:
        TrackerError: The answer is not a created issue.
    """

    try:
        if kind == 'github':
            return Issue(f'#{answer["number"]}', answer['html_url'], answer.get('state') == 'closed')

        if kind == 'gitlab':
            return Issue(f'#{answer["iid"]}', answer['web_url'], answer.get('state') == 'closed')

        if kind == 'jira':
            return Issue(answer['key'], f'{base.rstrip("/")}/browse/{answer["key"]}')

        if kind == 'linear':
            result = answer['data']['issueCreate']

            if not result.get('success'):
                raise TrackerError('Linear did not create the issue')

            return Issue(result['issue']['identifier'], result['issue']['url'])

        if kind == 'defectdojo':
            return Issue(f'#{answer["id"]}', f'{base.rstrip("/")}/finding/{answer["id"]}', issue_closed(kind, answer))

    except (KeyError, TypeError) as error:
        raise TrackerError(f'{kind} answered without the created issue') from error

    raise TrackerError(f'Unknown tracker {kind}')


def state_request(kind: str, base: str, project: str, token: str, key: str, account: Optional[str] = None) -> Optional[Request]:
    """
    The request that reads an issue's state, for the trackers that sync
    it back (GitHub, GitLab and DefectDojo); None for the others.
    """

    base = base.rstrip('/')
    number = key.lstrip('#')

    if kind == 'github':
        return Request('GET', f'{base}/repos/{project}/issues/{number}', _json({'Authorization': f'Bearer {token}', 'X-GitHub-Api-Version': '2022-11-28'}), {})

    if kind == 'gitlab':
        return Request('GET', f'{base}/api/v4/projects/{quote(project, safe="")}/issues/{number}', _json({'PRIVATE-TOKEN': token}), {})

    if kind == 'defectdojo' and number.isdigit():
        return Request('GET', f'{base}/api/v2/findings/{number}/', _json({'Authorization': f'Token {token}'}), {})

    return None


def issue_closed(kind: str, answer: Dict[str, Any]) -> bool:
    """
    Whether a read issue is closed.
    """

    if kind == 'defectdojo':
        return bool(answer.get('is_mitigated')) or answer.get('active') is False

    return answer.get('state') == 'closed'


def ticket_body(finding: Any, standards: List[Any], url: Optional[str]) -> str:
    """
    The default ticket body of a finding, in Markdown: severity and score,
    where, the description, how to reproduce, the fix, references.
    """

    lines = [
        f'**Severity:** {getattr(finding.severity, "value", finding.severity)}' + (f' (CVSS {finding.cvss_score})' if finding.cvss_score else ''),
    ]

    if finding.affected_url:
        lines.append(f'**Where:** {finding.affected_url}' + (f' (parameter `{finding.affected_parameter}`)' if finding.affected_parameter else ''))

    if finding.cwe_id:
        lines.append(f'**Weakness:** {finding.cwe_id}' + ''.join(f'; {item.framework} {item.id} {item.title}' for item in standards))

    for heading, text in (('Description', finding.description), ('How to reproduce', finding.poc), ('Remediation', finding.remediation)):
        if text:
            lines += ['', f'## {heading}', '', text.strip()]

    if finding.remediation_due:
        lines += ['', f'**Fix by:** {finding.remediation_due.isoformat()}']

    if url:
        lines += ['', f'Tracked in Phantom: {url}']

    return '\n'.join(lines)
