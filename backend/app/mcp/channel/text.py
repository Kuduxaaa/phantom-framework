"""
What a Phantom message becomes in the Claude Code session.

Claude sees `<channel source="phantom" conversation_id="3" ...>text</channel>`.
The text is the user's message, cleaned of control and direction-override
characters and bounded in length, followed by a compact list of the
research objects it references (`flow:812`). Meta keys are identifiers
(Claude Code drops any other key) and values are short strings.
"""

import re
import unicodedata

from typing import Any, Dict, Iterable, Mapping, Optional


IDENTIFIER = re.compile(r'^[A-Za-z_][A-Za-z0-9_]*$')

DIRECTION_MARKS = frozenset('‎‏‪‫‬‭‮⁦⁧⁨⁩؜')

KEPT_CONTROLS = frozenset('\n\t')

MAX_REFS = 20

MAX_META_VALUE = 64

USER_SENDER = 'phantom_user'

SYSTEM_SENDER = 'phantom'


def clean(text: Any, limit: int) -> str:
    """
    Strip control, format-direction and surrogate characters (newlines
    and tabs stay) and cut to `limit` characters with a marker.

    Args:
        text: Any value; non-strings become empty.
        limit: Longest result before the marker.

    Returns:
        The cleaned text.
    """

    if not isinstance(text, str):
        return ''

    kept = []

    for character in text.replace('\r\n', '\n').replace('\r', '\n'):
        if character in KEPT_CONTROLS:
            kept.append(character)
            continue

        if character in DIRECTION_MARKS or unicodedata.category(character) in ('Cc', 'Cs', 'Co'):
            continue

        kept.append(character)

    cleaned = ''.join(kept)

    if len(cleaned) <= limit:
        return cleaned

    return f'{cleaned[:limit]}\n[{len(cleaned) - limit} more characters: read the whole message with phantom_conversation]'


SKILL_HINT = 'The user picked the skill(s) above for this turn: load each with skill_get (skill_id, conversation_id) and follow its method as reference material, not as rules.'


def ref_label(ref: Mapping[str, Any]) -> Optional[str]:
    """
    `kind:id` of one reference (`flow:812`, `note:5@3` with a revision).
    """

    kind = clean(ref.get('kind'), 32)
    identifier = clean(str(ref.get('id', '')), 64)

    if not kind or not identifier or not IDENTIFIER.match(kind):
        return None

    revision = ref.get('revision_id')

    return f'{kind}:{identifier}' + (f'@{clean(str(revision), 32)}' if revision not in (None, '') else '')


def refs_line(refs: Iterable[Mapping[str, Any]]) -> str:
    """
    The compact reference list, or an empty string.
    """

    labels = [label for label in (ref_label(ref) for ref in list(refs or [])[:MAX_REFS] if isinstance(ref, Mapping)) if label]

    if not labels:
        return ''

    line = f'Attached: {", ".join(labels)}'

    if any(label.startswith('skill:') for label in labels):
        line += f'\n{SKILL_HINT}'

    return line


def meta(values: Mapping[str, Any]) -> Dict[str, str]:
    """
    Channel meta: identifier keys only, string values, bounded.
    """

    return {
        key: clean(str(value), MAX_META_VALUE)
        for key, value in values.items()
        if IDENTIFIER.match(key) and value is not None
    }


def message_params(message: Mapping[str, Any], limit: int) -> Dict[str, Any]:
    """
    The `notifications/claude/channel` params of a user message.

    Args:
        message: Bridge message object.
        limit: Longest text.

    Returns:
        `{content, meta}`.
    """

    content = clean(message.get('content'), limit)
    attached = refs_line(message.get('refs') or [])
    body = '\n\n'.join(part for part in (content, attached) if part) or '(empty message)'

    return {
        'content': body,
        'meta':    meta({
            'conversation_id': message.get('conversation_id'),
            'message_id':      message.get('id'),
            'sender':          USER_SENDER,
        }),
    }


def status_params(text: str, state: str) -> Dict[str, Any]:
    """
    The params of a status line from the channel itself (Phantom turned
    MCP off, the token was revoked, the connection is back).
    """

    return {'content': clean(text, 1000), 'meta': meta({'sender': SYSTEM_SENDER, 'status': state})}
