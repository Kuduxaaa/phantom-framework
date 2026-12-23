"""
The content of an answer as comparable facts.

A JSON body becomes `path = value` pairs, a page its visible texts, any
other text its lines; a binary body is compared as a whole. What changes
with every answer is left out on the way: fields named like a clock, a
request id or a CSRF token, hidden form fields, and dates and times
written into a page. Nothing else is reordered or rounded.

Some facts say more than others. A value with a digit or an address in
it (a total, an invoice number, an email) can tell one person's data from
another's; a menu label cannot. `telling` holds those, and an answer
without any proves nothing when two accounts get it.
"""

import hashlib
import html
import json
import re

from dataclasses import dataclass, field
from typing import Any, Dict, FrozenSet, List, Optional, Tuple

from app.core.proxy.content import decode_content, is_textual, media_type, sniff_mime


MAX_FACTS = 5_000

MAX_TEXT = 2_000_000

VOLATILE_KEY = re.compile(
    r'^(now|timestamp|ts|server_?time|current_?time|generated_?at|date_?generated|rendered_?at|request_?id|req_?id|trace_?id|span_?id|correlation_?id|'
    r'x_?request_?id|nonce|csrf.*|xsrf.*|_?csrf_?token|authenticity_?token|took|elapsed(_?ms)?|duration(_?ms)?|expires?(_?(in|at))?|last_?seen(_?at)?|'
    r'last_?(access|active|activity)(_?at)?|etag|uptime)$',
    re.I,
)

VIEWER_KEY = re.compile(r'^(viewer|current_?user|logged_?in_?(as|user)|session|requester)$', re.I)

IDENTITY_KEY = re.compile(r'^(id|_id|uuid|guid|email|e_?mail|user_?name|login|user_?id|account_?(id|number)|customer_?id|owner_?id|phone|sub)$', re.I)

PERSONAL_KEY = re.compile(
    r'^(e_?mail|email_?address|phone(_?number)?|mobile|address|street|postcode|zip|iban|card(_?number)?|account_?number|balance|salary|income|ssn|passport|'
    r'birth_?(date|day)|date_?of_?birth|dob|tax_?(id|number)|first_?name|last_?name|full_?name|customer|password|password_?hash|secret|api_?key|access_?token|refresh_?token)$',
    re.I,
)

EMAIL = re.compile(r'[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}')

OFFICE_EMAIL = re.compile(r'^(info|support|help|contact|hello|sales|press|privacy|legal|security|abuse|admin|office|team|jobs|careers|no-?reply|webmaster|marketing|billing)@', re.I)

CLOCK = re.compile(
    r'\d{4}-\d\d-\d\d[T ]\d\d:\d\d(:\d\d)?(\.\d+)?(Z|[+\-]\d\d:?\d\d)?|\b\d{1,2}:\d\d(:\d\d)?\s?([ap]m)?\b|'
    r'\b(Mon|Tue|Wed|Thu|Fri|Sat|Sun)[a-z]*,? \d{1,2} [A-Z][a-z]{2} \d{4}\b',
    re.I,
)

HIDDEN = re.compile(r'<(script|style|noscript|template|svg)\b[^>]*>.*?</\1\s*>|<!--.*?-->', re.I | re.S)

JSON_SCRIPT = re.compile(r'<script\b[^>]*(?:type=["\']application/json["\']|id=["\']__NEXT_DATA__["\'])[^>]*>(.*?)</script\s*>', re.I | re.S)

TAG = re.compile(r'<[^>]*>')

PASSWORD_FIELD = re.compile(r'<input\b[^>]*type=["\']?password', re.I)

BOILERPLATE = re.compile(r'©|\(c\)|copyright|all rights reserved|^v?\d+(\.\d+)+$|cookie', re.I)

Fact = Tuple[str, str]


@dataclass(frozen=True)
class Answer:
    """
    One HTTP answer to compare.

    Attributes:
        status: Status code, None without an answer.
        headers: Header pairs.
        body: Stored body bytes, content codings kept.
        size: Body size on the wire.
        truncated: Only the start of the body was kept.
        error: Why there is no answer.
    """

    status:    Optional[int]
    headers:   List[Tuple[str, str]] = field(default_factory=list)
    body:      bytes = b''
    size:      int = 0
    truncated: bool = False
    error:     Optional[str] = None

    def header(self, name: str) -> Optional[str]:
        """
        First value of a header, by lower-case name.
        """

        return next((value for key, value in self.headers if key.lower() == name), None)


@dataclass(frozen=True)
class Content:
    """
    The comparable content of an answer.

    Attributes:
        kind: `json`, `page`, `text`, `binary` or `empty`.
        mime: Media type.
        facts: What the body says, volatile parts left out.
        telling: The facts that can tell whose data it is.
        identity: Path -> value of fields that name an object or person.
        personal: The body holds personal or secret data.
        login_form: The page asks for a password.
        text: Readable text, for wording such as "access denied".
        data: Decoded top-level JSON object, if it is one.
        digest: SHA-256 of the decoded body.
        size: Decoded size.
    """

    kind:       str
    mime:       Optional[str] = None
    facts:      FrozenSet[Fact] = frozenset()
    telling:    FrozenSet[Fact] = frozenset()
    identity:   Dict[str, str] = field(default_factory=dict)
    personal:   bool = False
    login_form: bool = False
    text:       str = ''
    data:       Optional[Dict[str, Any]] = None
    digest:     str = ''
    size:       int = 0


def telling_value(key: str, value: Any) -> bool:
    """
    Whether a JSON value can tell one owner's data from another's.
    """

    if value is None or isinstance(value, bool):
        return False

    if isinstance(value, (int, float)):
        return bool(IDENTITY_KEY.match(key)) or abs(value) >= 100 or value != int(value)

    text = str(value).strip()

    return bool(text) and (bool(IDENTITY_KEY.match(key)) or bool(PERSONAL_KEY.match(key)) or len(text) >= 16 or any(char.isdigit() or char in '@ ' for char in text))


def leaves(data: Any, path: str = '', key: str = '') -> List[Tuple[str, str, Any]]:
    """
    (path, field name, value) of every leaf that is not volatile; an
    empty object or list is a leaf of its own.
    """

    found: List[Tuple[str, str, Any]] = []
    stack = [(data, path, key)]

    while stack and len(found) < MAX_FACTS:
        value, here, name = stack.pop()

        if isinstance(value, dict) and value:
            stack.extend((item, f'{here}.{child}' if here else str(child), str(child)) for child, item in value.items() if not VOLATILE_KEY.match(str(child)))

        elif isinstance(value, list) and value:
            stack.extend((item, f'{here}[{index}]', name) for index, item in enumerate(value))

        else:
            found.append((here, name, value))

    return found


def without_viewer(data: Any) -> Any:
    """
    A JSON object without the part that describes whoever asked, unless
    that is all there is.
    """

    if not isinstance(data, dict):
        return data

    rest = {key: value for key, value in data.items() if not VIEWER_KEY.match(str(key))}

    return rest or data


def json_content(data: Any, mime: Optional[str], text: str, digest: str, size: int) -> Content:
    """
    The content of a JSON body.
    """

    found = leaves(without_viewer(data))
    facts = {(path, json.dumps(value, ensure_ascii=False)[:500]) for path, _key, value in found}
    telling = {(path, json.dumps(value, ensure_ascii=False)[:500]) for path, key, value in found if telling_value(key, value)}
    personal = any(value not in (None, '', False) and (PERSONAL_KEY.match(key) or (isinstance(value, str) and EMAIL.fullmatch(value.strip()))) for _path, key, value in found)

    return Content(
        kind     = 'json',
        mime     = mime,
        facts    = frozenset(facts),
        telling  = frozenset(telling),
        identity = {path: str(value) for path, key, value in found if IDENTITY_KEY.match(key) and value not in (None, '')},
        personal = personal,
        text     = text[:4_000],
        data     = data if isinstance(data, dict) else None,
        digest   = digest,
        size     = size,
    )


def text_facts(chunks: List[str]) -> Tuple[FrozenSet[Fact], FrozenSet[Fact]]:
    """
    Facts of a list of texts: each text with how often it was seen, so a
    repeated line counts, and the ones that carry a number or an address.
    """

    seen: Dict[str, int] = {}
    facts: List[Fact] = []

    for chunk in chunks[:MAX_FACTS]:
        text = ' '.join(CLOCK.sub('', chunk).split())

        if not text:
            continue

        seen[text] = seen.get(text, 0) + 1
        facts.append((str(seen[text]), text[:500]))

    telling = [fact for fact in facts if any(char.isdigit() or char == '@' for char in fact[1]) and not BOILERPLATE.search(fact[1])]

    return frozenset(facts), frozenset(telling)


def page_content(text: str, mime: Optional[str], digest: str, size: int) -> Content:
    """
    The content of an HTML or XML body: its visible texts, and the data
    a single-page application embeds as JSON.
    """

    chunks = [html.unescape(chunk).strip() for chunk in TAG.split(HIDDEN.sub(' ', text))]
    chunks = [chunk for chunk in chunks if chunk]

    for embedded in JSON_SCRIPT.findall(text):
        try:
            chunks.extend(f'{path} = {value}' for path, _key, value in leaves(json.loads(embedded)) if value not in (None, ''))

        except ValueError:
            continue

    facts, telling = text_facts(chunks)
    visible = ' '.join(chunks)

    return Content(
        kind       = 'page',
        mime       = mime,
        facts      = facts,
        telling    = telling,
        personal   = any(not OFFICE_EMAIL.match(address) for address in EMAIL.findall(visible[:200_000])),
        login_form = bool(PASSWORD_FIELD.search(text)),
        text       = visible[:4_000],
        digest     = digest,
        size       = size,
    )


def read_content(answer: Answer) -> Content:
    """
    The comparable content of an answer.
    """

    if not answer.body:
        return Content('empty')

    data = decode_content(answer.body, answer.header('content-encoding')).data
    mime = media_type(answer.header('content-type')) or sniff_mime(data)
    digest = hashlib.sha256(data).hexdigest()

    if mime is not None and not is_textual(mime):
        return Content('binary', mime=mime, digest=digest, size=len(data))

    text = data[:MAX_TEXT].decode('utf-8', 'replace')

    if text.count('\ufffd') > len(text) // 20 + 2:
        return Content('binary', mime=mime, digest=digest, size=len(data))

    if (mime or '').endswith('json') or text.lstrip()[:1] in ('{', '['):
        try:
            return json_content(json.loads(text), mime, text, digest, len(data))

        except (ValueError, RecursionError):
            pass

    if any(kind in (mime or '') for kind in ('html', 'xml')) or text.lstrip()[:1] == '<':
        return page_content(text, mime, digest, len(data))

    facts, telling = text_facts(text.splitlines())

    return Content('text', mime=mime, facts=facts, telling=telling, personal=any(not OFFICE_EMAIL.match(address) for address in EMAIL.findall(text[:200_000])), text=text[:4_000], digest=digest, size=len(data))
