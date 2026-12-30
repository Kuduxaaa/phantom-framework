"""
What may leave Phantom in an answer.

A model that read hostile text can be talked into writing an image or a
link whose address carries data; a client that shows the message then
fetches it. So the words stay and the addresses go: images are dropped,
links keep their text, and a bare address becomes code, which no client
opens or previews. Whatever is left of the syntax of an image or a link is
broken up, also in code. Credentials are masked like in every export.
"""

import re

from dataclasses import dataclass
from typing import Any, Callable, List, Optional, Tuple

from app.core.redaction import redact_data, redact_text
from app.core.redaction.patterns import SENSITIVE_HEADER
from app.core.redaction.text import placeholder


MAX_ANSWER = 4_000

MAX_CARDS = 5

LARGEST_ID = 2**31 - 1

IMAGE = re.compile(r'!\[([^\]]*)\](\([^)]*\)|\[[^\]]*\])')

LINK = re.compile(r'\[([^\]]+)\]\([^)]*\)')

NAMED_LINK = re.compile(r'\[([^\]]+)\]\[[^\]]*\]')

DEFINITION = re.compile(r'^[ \t]*\[[^\]]+\]:.*$', re.MULTILINE)

LOADS = re.compile(r'</?(?:img|a|iframe|video|audio|source|object|embed|link|svg|picture)\b[^>]*>?', re.IGNORECASE)

ADDRESS = re.compile(r'<?\b(?:[a-z][a-z0-9+.-]{0,30}://|mailto:|www\.|(?:[a-z0-9-]{1,63}\.){1,8}[a-z]{2,24}(?=[/?#:]))[^\s<>`|]+>?', re.IGNORECASE)

REFERENCE = re.compile(r'\[\[(\w+):(\d{1,18})\]\]')

MENTION = re.compile(r'@+(?=(?:phantom|channel|here|everyone)\b)', re.IGNORECASE)
"""
Names that would call Phantom itself, or everybody.
"""

SECRET_LIKE = r'(?=[^\s]*(?:\d|=|(?-i:[a-z][A-Z])))'

COOKIES = re.compile(r'\b((?:set-)?cookie[ \t]*:[ \t]*)([^\n]+)', re.IGNORECASE)

SCHEMED = re.compile(rf'\b((?:Bearer|Basic|Digest|Token|Negotiate)[ \t]+)({SECRET_LIKE}[\w.~+/=-]{{8,}})', re.IGNORECASE)

NAMED = re.compile(rf'(?<![\w-])(([A-Za-z][\w-]{{2,63}})["\'`]?[ \t]*[:=][ \t]*["\'`]?)({SECRET_LIKE}[^\s"\'`]{{4,}})')

CODE = re.compile(
    r'((?:^|(?<=\n)) {0,3}```[^`\n]*\n(?:.*?\n)? {0,3}```[ \t]*(?=\n|$)'
    r'|(?<![`\\])(?P<ticks>`+)(?!`)(?:(?!\n[ \t]*\n).)+?(?<!`)(?P=ticks)(?!`))',
    re.DOTALL,
)
"""
Code as CommonMark reads it: a fence on lines of its own, or backticks
closed by exactly as many in the same paragraph. Whatever is taken for
code here and not by the reader's client would keep its addresses.
"""


@dataclass(frozen=True)
class Card:
    """
    A finding shown below an answer.
    """

    finding_id: int
    title:      str
    severity:   str
    where:      str
    scan_id:    Optional[int] = None
    url:        Optional[str] = None

    @property
    def numbers(self) -> str:
        return (f'Scan #{self.scan_id} · ' if self.scan_id else '') + f'Finding #{self.finding_id}'


def masked(text: str) -> str:
    """
    A text with its credentials masked, also inside a sentence.

    Exports hold raw messages, where a header starts its line; people and
    models quote one in the middle of a sentence. Masking too much costs
    nothing here.
    """

    text = redact_text(text)
    text = COOKIES.sub(lambda found: found.group(1) + placeholder(found.group(2), 'cookie'), text)
    text = SCHEMED.sub(lambda found: found.group(1) + placeholder(found.group(2), 'credential'), text)

    return NAMED.sub(lambda found: found.group(1) + placeholder(found.group(3), 'credential') if SENSITIVE_HEADER.search(found.group(2)) else found.group(0), text)


def masked_data(value: Any) -> Any:
    """
    Structured data with the credentials in all its texts masked.
    """

    def deep(item: Any) -> Any:
        if isinstance(item, str):
            return masked(item)

        if isinstance(item, dict):
            return {key: deep(part) for key, part in item.items()}

        return [deep(part) for part in item] if isinstance(item, list) else item

    return deep(redact_data(value))


def outside_code(text: str, change: Callable[[str], str]) -> str:
    """
    A text with everything but its code changed.
    """

    parts = []
    place = 0

    for found in CODE.finditer(text):
        parts += [change(text[place:found.start()]), found.group(0)]
        place = found.end()

    return ''.join([*parts, change(text[place:])])


def without_addresses(text: str) -> str:
    """
    A text whose links are only words.
    """

    for pattern, kept in ((IMAGE, r'\1'), (LINK, r'\1'), (NAMED_LINK, r'\1'), (DEFINITION, ''), (LOADS, '')):
        text = pattern.sub(kept, text)

    return ADDRESS.sub(lambda found: f'`{found.group(0).strip("<>")}`', text)


def outgoing(text: str) -> Tuple[str, List[int]]:
    """
    An answer as it may leave. Credentials are masked before and after the
    addresses go, since taking something out can join what was apart.

    Returns:
        The text, and the ids of the findings it names, each once.
    """

    text = masked(text)[:MAX_ANSWER * 2]
    findings = list(dict.fromkeys(int(number) for kind, number in REFERENCE.findall(text) if kind == 'finding' and int(number) <= LARGEST_ID))
    text = REFERENCE.sub(lambda found: f'{found.group(1)} #{found.group(2)}', text)
    text = masked(outside_code(text, without_addresses)).replace('![', '! [').replace('](', '] (')
    text = MENTION.sub('', text).strip()

    if len(text) > MAX_ANSWER:
        text = text[:MAX_ANSWER].rstrip() + '…'

    return text, findings


def plain(text: str, limit: int = 200) -> str:
    """
    A title or a place on one line, masked and shortened.
    """

    line = MENTION.sub('', masked(' '.join(text.split())))

    return line if len(line) <= limit else line[:limit - 1].rstrip() + '…'
