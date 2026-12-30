"""
Linear: the GraphQL documents Phantom sends, the comments it reads and
the replies it writes.
"""

import re

from datetime import datetime
from typing import Any, Dict, List, Optional, Sequence, Tuple

from app.core.integrations.outgoing import MAX_CARDS, Card
from app.core.integrations.questions import MAX_QUESTION, Question


WHOAMI = '{ viewer { id name app } organization { id name } }'

TEAMS = 'query($after: String) { teams(first: 100, after: $after) { nodes { id key name } pageInfo { hasNextPage endCursor } } }'

MENTIONS = """
query($teams: [ID!], $since: DateTimeOrDuration, $after: String) {
  comments(first: 50, after: $after, filter: {createdAt: {gt: $since}, body: {containsIgnoreCase: "@phantom"}, issue: {team: {id: {in: $teams}}}}) {
    nodes { id body createdAt user { id name app } parent { id } issue { id identifier previousIdentifiers title url team { id } } }
    pageInfo { hasNextPage endCursor }
  }
}
""".strip()
"""
`since` is a duration, so that Linear's clock decides what is recent.
"""

ISSUES = """
query($teams: [ID!], $numbers: [Float!], $after: String) {
  issues(first: 100, after: $after, includeArchived: true, filter: {team: {id: {in: $teams}}, number: {in: $numbers}}) {
    nodes { identifier url completedAt canceledAt }
    pageInfo { hasNextPage endCursor }
  }
}
""".strip()

REPLY = 'mutation($input: CommentCreateInput!) { commentCreate(input: $input) { success comment { id } } }'

CREATE = 'mutation($input: IssueCreateInput!) { issueCreate(input: $input) { success issue { identifier url } } }'

PRIORITIES = {'critical': 1, 'high': 2, 'medium': 3, 'low': 4, 'info': 4}

SIGNATURE = '**Phantom:** '

MENTION = re.compile(r'(?<![\w.+-])@phantom\b[:,]?', re.IGNORECASE)

SPECIAL = re.compile(r'([\\`*_\[\]<>#|~])')


def authorization(token: str) -> str:
    """
    A personal key is sent as it is, an OAuth token as a bearer.
    """

    return token if token.startswith('lin_api_') else f'Bearer {token}'


def record(value: Any) -> Dict[str, Any]:
    return value if isinstance(value, dict) else {}


def workspace_of(url: str) -> str:
    """
    The address of the Linear workspace an issue is in, empty when the
    address is not one of an issue.
    """

    workspace, found, _ = url.partition('/issue/')

    return workspace if found else ''


def issue_number(key: str) -> int:
    """
    The number in an issue key such as `SEC-42`, 0 when there is none.
    """

    number = key.rpartition('-')[2]

    return int(number) if number.isdecimal() else 0


def closed_issues(nodes: Sequence[Dict[str, Any]]) -> Dict[Tuple[str, str], bool]:
    """
    Whether each issue is done or cancelled, by workspace and key.
    """

    return {(workspace_of(str(node.get('url') or '')), str(node.get('identifier'))): bool(node.get('completedAt') or node.get('canceledAt')) for node in nodes}


def when(value: Any) -> Optional[float]:
    try:
        return datetime.fromisoformat(value).timestamp()

    except (TypeError, ValueError):
        return None


def question(comment: Dict[str, Any]) -> Optional[Question]:
    """
    The question of a comment, None when no person asks Phantom in it.
    """

    user, issue = record(comment.get('user')), record(comment.get('issue'))
    team = record(issue.get('team'))
    body = str(comment.get('body') or '')
    text = ' '.join(MENTION.sub(' ', body).split())

    if user.get('app') or body.startswith(SIGNATURE.strip()) or MENTION.search(body) is None or not all((comment.get('id'), user.get('id'), issue.get('id'), issue.get('identifier'), team.get('id'), text)):
        return None

    return Question(
        kind        = 'linear',
        event_id    = str(comment['id']),
        place_id    = str(team['id']),
        asker_id    = str(user['id']),
        asker       = str(user.get('name') or user['id']),
        text        = text[:MAX_QUESTION],
        thread      = str(record(comment.get('parent')).get('id') or comment['id']),
        issue_id    = str(issue['id']),
        issue_keys  = (str(issue['identifier']), *(str(key) for key in issue.get('previousIdentifiers') or ())),
        issue_title = str(issue.get('title') or ''),
        issue_url   = str(issue.get('url') or ''),
        asked_at    = when(comment.get('createdAt')),
    )


def escape(text: str) -> str:
    return SPECIAL.sub(r'\\\1', text)


def reply(answer: str, cards: Sequence[Card], signed: bool) -> str:
    """
    An answer as the Markdown of a comment.

    Args:
        answer: The answer.
        cards: Findings it names.
        signed: Say that Phantom wrote it, where the author shown is the
            owner of the key.
    """

    parts: List[str] = [f'{SIGNATURE}{answer}' if signed else answer]

    for card in cards[:MAX_CARDS]:
        title = f'[{escape(card.title)}]({card.url})' if card.url else escape(card.title)
        parts.append(f'> **{title}**\n> {card.severity.capitalize()} · {escape(card.where)}\n> {card.numbers}')

    return '\n\n'.join(parts)
