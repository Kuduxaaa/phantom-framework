"""
Slack: the envelopes of Socket Mode and the messages Phantom writes.
"""

import re

from typing import Any, Dict, List, Optional, Sequence

from app.core.integrations.outgoing import MAX_CARDS, Card, outside_code
from app.core.integrations.questions import MAX_QUESTION, Question


COMMAND = '/phantom'

MENTION_EVENT = 'app_mention'

SECTION_LIMIT = 3_000

USAGE = f'Ask with `{COMMAND} ask <question>`. Only you see the answer.'

LOOKING = 'Phantom is looking. Only you will see the answer.'

NOT_HERE = 'Phantom does not answer in this channel.'

USER_MENTION = re.compile(r'<@[UW][A-Z0-9]+(?:\|[^>]*)?>')

HEADING = re.compile(r'^#{1,6}[ \t]+(.+?)[ \t]*#*$', re.MULTILINE)

BOLD = re.compile(r'\*\*(.+?)\*\*|__(.+?)__')

BULLET = re.compile(r'^([ \t]*)[-*+][ \t]+', re.MULTILINE)


def unescape(text: str) -> str:
    return text.replace('&lt;', '<').replace('&gt;', '>').replace('&amp;', '&')


def escape(text: str) -> str:
    """
    Text that Slack shows as it is: without this `<!channel>` would
    notify everybody and `<https://…|text>` would be a link.
    """

    return text.replace('&', '&amp;').replace('<', '&lt;').replace('>', '&gt;')


def words(value: Any) -> str:
    return value if isinstance(value, str) else ''


def number(value: Any) -> Optional[float]:
    return float(value) if isinstance(value, (int, float)) and not isinstance(value, bool) else None


def mention(payload: Dict[str, Any], team_id: str) -> Optional[Question]:
    """
    The question of an `events_api` envelope, None for anything that is
    not a person mentioning the app.

    Args:
        payload: The envelope's payload.
        team_id: The connected Slack workspace.
    """

    event = payload.get('event')

    if not isinstance(event, dict) or event.get('type') != MENTION_EVENT or event.get('bot_id') or event.get('subtype'):
        return None

    asker, channel, stamp, event_id = (words(value) for value in (event.get('user'), event.get('channel'), event.get('ts'), payload.get('event_id')))
    text = ' '.join(unescape(USER_MENTION.sub(' ', words(event.get('text')))).split())

    if not (asker and channel and stamp and event_id and text):
        return None

    theirs = {words(event.get(field)) for field in ('team', 'user_team', 'source_team') if event.get(field)}
    shared = bool(payload.get('is_ext_shared_channel'))

    return Question(
        kind     = 'slack',
        event_id = event_id,
        place_id = channel,
        asker_id = asker,
        asker    = asker,
        text     = text[:MAX_QUESTION],
        thread   = words(event.get('thread_ts')) or stamp,
        asked_at = number(payload.get('event_time')),
        outsider = words(payload.get('team_id')) != team_id or bool(theirs - {team_id}) or (shared and not theirs),
    )


def command(payload: Dict[str, Any], envelope_id: str, team_id: str) -> Optional[Question]:
    """
    The question of a slash command, None when it asks nothing.
    """

    verb, _, text = words(payload.get('text')).strip().partition(' ')
    asker, channel = words(payload.get('user_id')), words(payload.get('channel_id'))

    if payload.get('command') != COMMAND or verb.lower() != 'ask' or not (text.strip() and asker and channel):
        return None

    return Question(
        kind     = 'slack',
        event_id = envelope_id,
        place_id = channel,
        asker_id = asker,
        asker    = words(payload.get('user_name')) or asker,
        text     = unescape(text.strip())[:MAX_QUESTION],
        private  = True,
        outsider = words(payload.get('team_id')) != team_id,
    )


def mrkdwn(text: str) -> str:
    """
    Markdown in Slack's own markup, everything else escaped.
    """

    def shaped(part: str) -> str:
        part = HEADING.sub(r'**\1**', part)
        part = BULLET.sub(r'\1• ', part)

        return BOLD.sub(lambda found: f'*{found.group(1) or found.group(2)}*', part)

    return outside_code(escape(text), shaped)


def card_text(card: Card) -> str:
    title = escape(card.title)

    if card.url:
        title = f'<{card.url}|{title.replace("|", "¦")}>'

    return f'*{title}*\n{escape(card.severity.capitalize())} · {escape(card.where)}\n{card.numbers}'


def section(text: str) -> Dict[str, Any]:
    return {'type': 'section', 'text': {'type': 'mrkdwn', 'text': text, 'verbatim': True}}


def pieces(text: str, limit: int = SECTION_LIMIT) -> List[str]:
    """
    A long text in pieces a section can hold, cut at line ends or spaces
    where there are any.
    """

    found = []

    while len(text) > limit:
        cut = max(text.rfind('\n', 1, limit), text.rfind(' ', 1, limit))
        cut = cut if cut > limit // 2 else limit
        found.append(text[:cut])
        text = text[cut:].lstrip()

    return [*found, text]


def message(answer: str, cards: Sequence[Card]) -> Dict[str, Any]:
    """
    An answer as the arguments of `chat.postMessage`.
    """

    shown = mrkdwn(answer)
    blocks = [section(piece) for piece in pieces(shown) if piece.strip()]

    if cards:
        blocks.append({'type': 'divider'})
        blocks += [section(card_text(card)) for card in cards[:MAX_CARDS]]

    return {'text': shown[:SECTION_LIMIT], 'blocks': blocks, 'unfurl_links': False, 'unfurl_media': False}
