"""
What injected markup becomes in a page.

A reflected payload is only worth reporting where a browser would act on
it: as an element of its own, in an event handler, in a script's code or in
a `javascript:` address. The same text inside a quoted attribute, a string
literal, a comment, a `<textarea>` or a plain text answer does nothing.
"""

import re

from html import escape, unescape
from html.parser import HTMLParser
from typing import Dict, Iterable, List, Optional, Set, Tuple
from urllib.parse import parse_qsl, quote, unquote, urlsplit


MAX_MARKUP_CHARS = 2_000_000

HTML_TYPES = ('text/html', 'application/xhtml+xml', 'image/svg+xml')

INERT = frozenset({'textarea', 'title', 'style', 'xmp', 'iframe', 'noembed', 'noframes', 'noscript', 'template', 'plaintext'})
"""
Elements whose content is text, or is not rendered, while scripts run.
"""

SCRIPT_TYPES = frozenset({'', 'module', 'text/javascript', 'application/javascript', 'text/ecmascript', 'application/ecmascript', 'application/x-javascript', 'text/jscript'})

ADDRESSES = frozenset({
    ('a', 'href'), ('area', 'href'), ('a', 'xlink:href'), ('iframe', 'src'), ('frame', 'src'), ('embed', 'src'), ('object', 'data'),
    ('form', 'action'), ('button', 'formaction'), ('input', 'formaction'),
})
"""
Where a `javascript:` address runs.
"""

BEFORE_REGEX = frozenset('(,=:[!&|?{};+-*%~^<>')


def is_markup(headers: Dict[str, str], body: str) -> bool:
    """
    Whether a browser renders the answer as markup: by its declared type,
    or by its first tag when it declares none.
    """

    declared = next((value for name, value in headers.items() if name.lower() == 'content-type'), '').split(';')[0].strip().lower()

    if declared:
        return declared in HTML_TYPES

    return re.match(r'\s*<(?:!doctype|html|head|body|svg|script|[a-z])', body, re.IGNORECASE) is not None


def script_code(source: str) -> str:
    """
    A script with its strings, comments and regular expressions blanked
    out, so what is left is code. Expressions in template literals stay.
    """

    out: List[str] = []
    templates: List[int] = []
    depth = 0
    index = 0
    last = ''
    size = len(source)

    def skip(end: int) -> None:
        nonlocal index

        out.append(' ' * (min(end, size) - index))
        index = min(end, size)

    def literal(start: int, quote: str) -> int:
        """
        The offset after a string that starts at `start`; a line break
        ends an unclosed one.
        """

        at = start

        while at < size:
            if source[at] == '\\':
                at += 2

                continue

            if source[at] == quote:
                return at + 1

            if source[at] == '\n':
                return at

            at += 1

        return size

    def template(start: int) -> Tuple[int, bool]:
        """
        The offset where template text ends, and whether an expression
        follows.
        """

        at = start

        while at < size:
            if source[at] == '\\':
                at += 2

                continue

            if source[at] == '`':
                return at + 1, False

            if source.startswith('${', at):
                return at + 2, True

            at += 1

        return size, False

    def expression(start: int) -> Optional[int]:
        """
        The offset after a regular expression, or None when the slash
        divides.
        """

        at, listed = start, False

        while at < size and source[at] != '\n':
            if source[at] == '\\':
                at += 2

                continue

            if source[at] == '[':
                listed = True

            elif source[at] == ']':
                listed = False

            elif source[at] == '/' and not listed:
                return at + 1

            at += 1

        return None

    while index < size:
        char = source[index]

        if source.startswith('//', index) or source.startswith('<!--', index):
            end = source.find('\n', index)
            skip(size if end < 0 else end)

            continue

        if source.startswith('/*', index):
            end = source.find('*/', index + 2)
            skip(size if end < 0 else end + 2)

            continue

        if char in '"\'':
            skip(literal(index + 1, char))
            last = '"'

            continue

        if char == '`' or (char == '}' and templates and templates[-1] == depth):
            if char == '}':
                templates.pop()

            end, opened = template(index + 1)
            skip(end)

            if opened:
                templates.append(depth)

            last = '(' if opened else '"'

            continue

        if char == '/' and (not last or last in BEFORE_REGEX):
            end = expression(index + 1)

            if end is not None:
                skip(end)
                last = '"'

                continue

        if char == '{':
            depth += 1

        elif char == '}':
            depth = max(depth - 1, 0)

        if not char.isspace():
            last = char

        out.append(char)
        index += 1

    return ''.join(out)


class _Reader(HTMLParser):
    """
    Collects the element names of a page and the code it would run.
    """

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)

        self.tags: List[str] = []
        self.attributes: List[Tuple[str, str]] = []
        self.code: List[str] = []
        self._inert: Optional[str] = None
        self._script: Optional[bool] = None

    def parse_comment(self, i: int, report: bool = True) -> int:
        """
        The offset after a comment. A browser closes `<!-->` and `<!--->`
        at once; Python 3.12 reads on to the next `-->` and would hide the
        markup in between.
        """

        for empty in ('<!-->', '<!--->'):
            if self.rawdata.startswith(empty, i):
                return i + len(empty)

        return super().parse_comment(i, report)

    def handle_starttag(self, tag: str, attrs: List[Tuple[str, Optional[str]]]) -> None:
        if self._inert is not None:
            return

        self.tags.append(tag)

        values: Dict[str, str] = {}

        for name, value in attrs:
            values.setdefault(name.lower(), value or '')

        self.attributes.extend((tag, name) for name in values)

        for name, value in values.items():
            if re.fullmatch(r'on[a-z]+', name):
                self.code.append(value)

            elif (tag, name) in ADDRESSES:
                address = re.sub(r'[\t\r\n]', '', value).lstrip('\x00\x01\x02\x03\x04\x05\x06\x07\x08\x0b\x0c\x0e\x0f\x10\x11\x12\x13\x14\x15\x16\x17\x18\x19\x1a\x1b\x1c\x1d\x1e\x1f ')

                if address[:11].lower() == 'javascript:':
                    self.code.append(unquote(address[11:]))

        if tag in INERT:
            self._inert = tag

        elif tag == 'script':
            self._script = values.get('type', '').split(';')[0].strip().lower() in SCRIPT_TYPES and 'src' not in values

    def handle_startendtag(self, tag: str, attrs: List[Tuple[str, Optional[str]]]) -> None:
        self.handle_starttag(tag, attrs)

    def handle_endtag(self, tag: str) -> None:
        if tag == self._inert:
            self._inert = None

        if tag == 'script':
            self._script = None

    def handle_data(self, data: str) -> None:
        if self._script and self._inert is None:
            self.code.append(data)


def _read(body: str) -> _Reader:
    reader = _Reader()
    reader.feed(body[:MAX_MARKUP_CHARS])
    reader.close()

    return reader


def read_markup(body: str) -> Tuple[Set[str], str]:
    """
    The element names of a page, and the code it runs with its strings
    and comments blanked out, one script or handler per line.
    """

    reader = _read(body)

    return set(reader.tags), '\n'.join(script_code(code) for code in reader.code)


def _mentioned(body: str, values: Iterable[str]) -> bool:
    """
    Whether the page holds the words of any value at all, which saves
    parsing the many pages that do not.
    """

    text = unescape(body).lower()

    return any(word.lower() in text for value in values for word in re.findall(r'\w{4,}', value)[:1] or [value])


def match_markup(headers: Dict[str, str], body: str, script: List[str], tags: List[str], every: bool = False) -> bool:
    """
    Whether a page runs a script text or holds an element.

    Args:
        headers: Response headers.
        body: Response body as text.
        script: Texts looked for in code that runs.
        tags: Element names looked for.
        every: All of them, not any.
    """

    if not body or not (script or tags) or not is_markup(headers, body) or not _mentioned(body, [*script, *tags]):
        return False

    names, code = read_markup(body)
    found = [text in code for text in script] + [name.lower() in names for name in tags]

    return all(found) if every else any(found)


MEANINGS = {
    'runs':    'came back unencoded and becomes code the page runs',
    'markup':  'came back unencoded and adds elements or attributes to the page',
    'inert':   'came back unencoded, but stays text where it lands: it does not add markup or code',
    'encoded': 'came back encoded: it stays text and does not run',
    'text':    'came back, but the answer is not HTML, so a browser does not run it',
    'absent':  'is not in the answer',
}

SPECIAL = re.compile(r'[<>"\'`]|javascript:', re.IGNORECASE)

MAX_REFLECTED = 20


def _structure(body: str) -> Tuple[List[str], List[Tuple[str, str]]]:
    reader = _read(body)

    return reader.tags, reader.attributes


def _encodings(value: str) -> List[str]:
    """
    The common ways a server writes a value so it stays text.
    """

    full = escape(value)

    return [
        full, full.replace('&#x27;', '&#39;'), full.replace('&#x27;', "'"), full.replace('&quot;', '&#34;').replace('&#x27;', '&#39;'),
        escape(value, quote=False), quote(value), quote(value, safe=''), value.replace('\\', '\\\\').replace('"', '\\"'),
        value.replace('<', '\\u003c').replace('>', '\\u003e').replace('"', '\\"'),
    ]


def _outcome(value: str, body: str, rendered: bool) -> str:
    raw = value in body

    if not raw:
        return 'encoded' if any(form in body for form in _encodings(value)) else 'absent'

    if not rendered:
        return 'text'

    harmless = body.replace(value, 'phantomreflected')
    code, plain = (' '.join(read_markup(text)[1].split()) for text in (body, harmless))

    if code != plain:
        return 'runs'

    return 'markup' if _structure(body) != _structure(harmless) else 'inert'


def reflections(url: str, form: Optional[str], headers: Dict[str, str], body: str) -> List[Dict[str, str]]:
    """
    What became of each request value that could be markup or code.

    Args:
        url: Address requested.
        form: URL-encoded request body, if any.
        headers: Response headers.
        body: Response body as text.

    Returns:
        [{parameter, result, meaning}], for values holding quotes, angle
        brackets or a `javascript:` address only.
    """

    body = body[:MAX_MARKUP_CHARS]
    pairs = parse_qsl(urlsplit(url).query, keep_blank_values=True)

    if form:
        pairs += parse_qsl(form[:MAX_MARKUP_CHARS], keep_blank_values=True)

    rendered = is_markup(headers, body)
    found = []

    for name, value in pairs:
        if len(value) > 1 and SPECIAL.search(value):
            result = _outcome(value, body, rendered)
            found.append({'parameter': name[:100], 'result': result, 'meaning': f'The value {MEANINGS[result]}.'})

        if len(found) == MAX_REFLECTED:
            break

    return found


def classify(value: str, headers: Dict[str, str], body: str) -> Tuple[str, str]:
    """
    What became of a single reflected value, wherever it was sent (a path
    segment, say), read the same way as a query value.

    Args:
        value: The value that was placed in the request.
        headers: Response headers.
        body: Response body as text.

    Returns:
        `(result, meaning)`, result one of runs, markup, inert, encoded,
        text, absent.
    """

    body = body[:MAX_MARKUP_CHARS]
    result = _outcome(value, body, is_markup(headers, body))

    return result, f'The value {MEANINGS[result]}.'
