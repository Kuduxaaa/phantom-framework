"""
Conditions of `dsl` matchers as expressions: names of the response,
text, numbers, calls, comparisons, `&&`, `||`, `!` and parentheses.

An expression is parsed first and evaluated over given values, so text
from a scanned site is always data and never read as an expression.
Nothing here runs code: only the functions listed in `FUNCTIONS` exist.
"""

import base64
import hashlib
import html
import re

from typing import Any, Callable, Dict, FrozenSet, List, Set, Tuple
from urllib.parse import quote, unquote


MAX_LENGTH = 5_000

MAX_TEXT = 10 * 1024 * 1024

MAX_DEPTH = 60

TOKEN = re.compile(r"""
    \s*(?:
        (?P<number>\d+(?:\.\d+)?)
      | (?P<text>"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*')
      | (?P<name>[A-Za-z_][A-Za-z0-9_]*)
      | (?P<sign>&&|\|\||==|!=|>=|<=|=~|!~|[!<>()+\-*,])
    )
""", re.VERBOSE)

ESCAPES = {'n': '\n', 'r': '\r', 't': '\t', '0': '\0'}

FLAGS = re.compile(r'^\(\?([a-zA-Z]+)\)')

RESPONSE_NAMES: FrozenSet[str] = frozenset({
    'status_code', 'content_length', 'body', 'header', 'all_headers', 'headers', 'response', 'all', 'raw', 'duration',
})

HEADER_NAMES: FrozenSet[str] = frozenset({
    'content_type', 'location', 'server', 'set_cookie', 'x_powered_by', 'www_authenticate', 'content_disposition',
    'access_control_allow_origin', 'access_control_allow_credentials', 'content_security_policy', 'x_frame_options',
    'strict_transport_security', 'x_content_type_options', 'x_generator', 'etag', 'last_modified', 'content_encoding',
})


class ExpressionError(ValueError):
    """
    The text is no expression this module evaluates.
    """


class HeaderText(str):
    """
    Response headers as text. Their names have no case of their own, so
    looking for something in them ignores it.
    """


def portable_regex(pattern: str, ignore_case: bool = False) -> str:
    """
    A pattern written for Go's `regexp`, for Python: matched line breaks
    and `^` the way Go does, whatever flags the search uses.

    Raises:
        ExpressionError: The pattern uses something Python reads otherwise.
    """

    written = FLAGS.match(pattern)
    flags = set(written.group(1)) if written else set()
    rest = pattern[written.end():] if written else pattern

    if flags - set('ims') or '[[:' in rest or r'\Q' in rest or r'\p{' in rest or FLAGS.search(rest) or '(?U' in rest:
        raise ExpressionError(f'the pattern {pattern[:80]!r} uses syntax that is not supported')

    on = ''.join(sorted(flags | ({'i'} if ignore_case else set())))
    off = ''.join(flag for flag in 'ms' if flag not in flags)
    changed = f'(?{on}{f"-{off}" if off else ""}:' + rest.replace(r'\z', r'\Z') + ')'

    try:
        re.compile(changed)

    except re.error as error:
        raise ExpressionError(f'the pattern {pattern[:80]!r} does not compile: {error}') from error

    return changed


def tokens(text: str) -> List[Tuple[str, Any]]:
    if len(text) > MAX_LENGTH:
        raise ExpressionError(f'longer than {MAX_LENGTH} characters')

    found: List[Tuple[str, Any]] = []
    position = 0
    end = len(text.rstrip())

    while position < end:
        match = TOKEN.match(text, position)

        if match is None:
            raise ExpressionError(f'cannot read {text[position:position + 30].strip()!r}')

        position = match.end()
        kind = match.lastgroup or ''
        value: Any = match.group(kind)

        if kind == 'number':
            value = float(value) if '.' in value else int(value)
        elif kind == 'text':
            value = re.sub(r'\\(.)', lambda escape: ESCAPES.get(escape.group(1), escape.group(1) if escape.group(1) in '"\'\\' else escape.group(0)), value[1:-1], flags=re.DOTALL)

        found.append((kind, value))

    return found


class Parser:
    """
    Recursive descent over the tokens, loosest operator first.
    """

    LEVELS = (('||',), ('&&',), ('==', '!=', '>=', '<=', '>', '<', '=~', '!~', 'contains'), ('+', '-'), ('*',))

    def __init__(self, text: str):
        self.items = tokens(text)
        self.at = 0
        self.depth = 0

    def peek(self) -> Any:
        kind, value = self.items[self.at] if self.at < len(self.items) else ('end', None)

        return value if kind == 'sign' or (kind == 'name' and value == 'contains') else None

    def take(self) -> Tuple[str, Any]:
        if self.at >= len(self.items):
            raise ExpressionError('ends too early')

        self.at += 1

        return self.items[self.at - 1]

    def expect(self, sign: str) -> None:
        if self.take() != ('sign', sign):
            raise ExpressionError(f'expected {sign!r}')

    def whole(self) -> Tuple:
        node = self.level(0)

        if self.at != len(self.items):
            raise ExpressionError(f'unexpected {self.items[self.at][1]!r}')

        return node

    def level(self, number: int) -> Tuple:
        if number == len(self.LEVELS):
            return self.single()

        left = self.level(number + 1)

        while self.peek() in self.LEVELS[number]:
            operator = self.take()[1]
            left = ('binary', operator, left, self.level(number + 1))

        return left

    def single(self) -> Tuple:
        self.depth += 1

        if self.depth > MAX_DEPTH:
            raise ExpressionError('nested too deeply')

        try:
            kind, value = self.take()

            if kind in ('number', 'text'):
                return ('value', value)

            if (kind, value) == ('sign', '!'):
                return ('not', self.single())

            if (kind, value) == ('sign', '-'):
                return ('binary', '-', ('value', 0), self.single())

            if (kind, value) == ('sign', '('):
                node = self.level(0)
                self.expect(')')

                return node

            if kind != 'name':
                raise ExpressionError(f'unexpected {value!r}')

            if self.at < len(self.items) and self.items[self.at] == ('sign', '('):
                return ('call', value, self.arguments())

            return ('value', value == 'true') if value in ('true', 'false') else ('name', value)

        finally:
            self.depth -= 1

    def arguments(self) -> List[Tuple]:
        self.expect('(')
        found: List[Tuple] = []

        while self.peek() != ')':
            found.append(self.level(0))

            if self.peek() != ')':
                self.expect(',')

        self.expect(')')

        return found


def parse(text: str) -> Tuple:
    """
    Read an expression.

    Raises:
        ExpressionError: It is none.
    """

    return Parser(text).whole()


def used(node: Tuple) -> Tuple[Set[str], Set[str]]:
    """
    The names and the functions an expression uses.
    """

    names: Set[str] = set()
    functions: Set[str] = set()

    if node[0] == 'name':
        names.add(node[1])
    elif node[0] == 'call':
        functions.add(node[1])

    for part in node[1:]:
        for child in part if isinstance(part, list) else [part]:
            if isinstance(child, tuple):
                inner = used(child)
                names |= inner[0]
                functions |= inner[1]

    return names, functions


def as_text(value: Any) -> str:
    if isinstance(value, bool):
        return 'true' if value else 'false'

    return value if isinstance(value, str) else str(value)


def as_number(value: Any) -> float:
    try:
        return float(value)

    except (TypeError, ValueError) as error:
        raise ExpressionError(f'{as_text(value)[:40]!r} is no number') from error


def holds(text: Any, part: Any) -> bool:
    if isinstance(text, HeaderText):
        return as_text(part).lower() in text.lower()

    return as_text(part) in as_text(text)


def finds(pattern: Any, text: Any) -> bool:
    return re.search(portable_regex(as_text(pattern), isinstance(text, HeaderText)), as_text(text)) is not None


def bounded(size: int) -> int:
    if size > MAX_TEXT:
        raise ExpressionError('the result is too long')

    return size


def digest(name: str) -> Callable[[Any], str]:
    return lambda text: hashlib.new(name, as_text(text).encode()).hexdigest()


def repeated(text: Any, count: Any) -> str:
    bounded(len(as_text(text)) * int(as_number(count)))

    return as_text(text) * int(as_number(count))


FUNCTIONS: Dict[str, Callable[..., Any]] = {
    'contains':      holds,
    'contains_all':  lambda text, *parts: all(holds(text, part) for part in parts),
    'contains_any':  lambda text, *parts: any(holds(text, part) for part in parts),
    'starts_with':   lambda text, *parts: as_text(text).startswith(tuple(as_text(part) for part in parts)),
    'ends_with':     lambda text, *parts: as_text(text).endswith(tuple(as_text(part) for part in parts)),
    'regex':         finds,
    'len':           lambda text: len(as_text(text)),
    'to_lower':      lambda text: as_text(text).lower(),
    'tolower':       lambda text: as_text(text).lower(),
    'to_upper':      lambda text: as_text(text).upper(),
    'toupper':       lambda text: as_text(text).upper(),
    'trim_space':    lambda text: as_text(text).strip(),
    'replace':       lambda text, old, new: as_text(text).replace(as_text(old), as_text(new)),
    'reverse':       lambda text: as_text(text)[::-1],
    'repeat':        repeated,
    'concat':        lambda *parts: ''.join(as_text(part) for part in parts),
    'to_string':     as_text,
    'to_number':     as_number,
    'md5':           digest('md5'),
    'sha1':          digest('sha1'),
    'sha256':        digest('sha256'),
    'sha512':        digest('sha512'),
    'base64':        lambda text: base64.b64encode(as_text(text).encode()).decode(),
    'base64_decode': lambda text: base64.b64decode(as_text(text)).decode('utf-8', 'replace'),
    'hex_encode':    lambda text: as_text(text).encode().hex(),
    'hex_decode':    lambda text: bytes.fromhex(as_text(text)).decode('utf-8', 'replace'),
    'url_encode':    lambda text: quote(as_text(text), safe=''),
    'url_decode':    lambda text: unquote(as_text(text)),
    'html_escape':   lambda text: html.escape(as_text(text)),
    'html_unescape': lambda text: html.unescape(as_text(text)),
}


def same(left: Any, right: Any) -> bool:
    if isinstance(left, (int, float)) and isinstance(right, (int, float)):
        return left == right

    return as_text(left) == as_text(right)


def added(left: Any, right: Any) -> Any:
    if isinstance(left, str) or isinstance(right, str):
        bounded(len(as_text(left)) + len(as_text(right)))

        return as_text(left) + as_text(right)

    return left + right


BINARY: Dict[str, Callable[[Any, Any], Any]] = {
    '==':       same,
    '!=':       lambda left, right: not same(left, right),
    '>':        lambda left, right: as_number(left) > as_number(right),
    '<':        lambda left, right: as_number(left) < as_number(right),
    '>=':       lambda left, right: as_number(left) >= as_number(right),
    '<=':       lambda left, right: as_number(left) <= as_number(right),
    '=~':       lambda left, right: finds(right, left),
    '!~':       lambda left, right: not finds(right, left),
    'contains': holds,
    '+':        added,
    '-':        lambda left, right: as_number(left) - as_number(right),
    '*':        lambda left, right: as_number(left) * as_number(right),
}


def evaluate(node: Tuple, names: Dict[str, Any], functions: Dict[str, Callable[..., Any]] = FUNCTIONS) -> Any:
    """
    The value of a parsed expression.

    Args:
        node: What `parse` returned.
        names: Values of the names it may use.
        functions: Functions it may call.

    Raises:
        ExpressionError: A name or function is unknown, or a function
            cannot work on what it was given.
    """

    kind = node[0]

    if kind == 'value':
        return node[1]

    if kind == 'name':
        if node[1] not in names:
            raise ExpressionError(f'{node[1]!r} is not known')

        return names[node[1]]

    if kind == 'not':
        return not evaluate(node[1], names, functions)

    if kind == 'call':
        function = functions.get(node[1])

        if function is None:
            raise ExpressionError(f'the function {node[1]!r} is not supported')

        arguments = [evaluate(item, names, functions) for item in node[2]]

        try:
            return function(*arguments)

        except (TypeError, ValueError, ArithmeticError) as error:
            raise ExpressionError(f'{node[1]}: {error}') from error

    _kind, operator, left, right = node

    if operator in ('&&', '||'):
        first = bool(evaluate(left, names, functions))

        return first if first == (operator == '||') else bool(evaluate(right, names, functions))

    return BINARY[operator](evaluate(left, names, functions), evaluate(right, names, functions))


def response_names(response: Dict[str, Any]) -> Dict[str, Any]:
    """
    What an expression can ask about a response. Each header is a name of
    its own too: `content_type`, `set_cookie`; one that did not come is
    empty.
    """

    headers = {str(name).lower(): str(value) for name, value in (response.get('headers') or {}).items()}
    body = response.get('body') or ''
    lines = HeaderText('\n'.join(f'{name}: {value}' for name, value in headers.items()))
    everything = HeaderText(f'{lines}\n\n{body}')

    return {
        **{name: '' for name in HEADER_NAMES},
        **{name.replace('-', '_'): HeaderText(value) for name, value in headers.items()},
        'status_code':    response.get('status_code') or 0,
        'content_length': len(body),
        'body':           body,
        'duration':       response.get('elapsed') or 0,
        **{name: lines for name in ('header', 'headers', 'all_headers')},
        **{name: everything for name in ('response', 'all', 'raw')},
        **{name: response.get(name) or '' for name in ('interactsh_protocol', 'interactsh_request')},
    }
