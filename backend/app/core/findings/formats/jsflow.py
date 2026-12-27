"""
Data flow in JavaScript and TypeScript source (`docs/guides/findings.md`,
"Source code"): a value a page or a server reads from the request,
followed inside each function to a call or an assignment that must not
receive it as is. The code is read as text, never run.

Two kinds of input are followed. In the browser, what the address, the
referrer, a cookie or storage holds reaches `innerHTML`, `document.write`,
`eval` or `location` (DOM-based cross-site scripting and open redirect).
On a server, `req.query`, `req.body`, `req.params`, `req.headers` and
`req.cookies` reach a shell command, `eval`, a file path, a database
query, an outgoing request, an unsafe deserialiser (`unserialize`), a
template built at run time (`nunjucks.renderString`, `ejs.render`) or the
response.

As with Python (`pyflow.py`), PHP (`phpflow.py`) and Java (`javaflow.py`), only what can be
followed is reported. A value turned into a number, checked against a
list, or passed through an escape (`encodeURIComponent`, a sanitiser,
`textContent`) for the use it reaches is dropped, so a weakness across
functions is missed rather than guessed.
"""

import re

from typing import Any, Dict, FrozenSet, List, NamedTuple, Optional, Set, Tuple

from app.core.findings.formats.phpflow import XSS
from app.core.findings.formats.pyflow import CODE, COMMAND, FETCH, READ, REDIRECT, SQL, TEMPLATE, UNPACK, Kind

XXE = Kind('XML external entity injection in source code', 'CWE-611', 'high', 'Parse untrusted XML with entity resolution left off: do not pass `noent` or `replaceEntities` to libxmljs, which keeps both off by default.')

XPATH = Kind('XPath injection in source code', 'CWE-643', 'high', 'Do not build the XPath expression from the request; keep the query fixed and bind the value, or match it against a known set first.')

XML_PARSERS = {'parsexml', 'parsexmlstring', 'parsexmlasync'}
"""
libxmljs parse calls. The library leaves entity resolution off unless an
options object turns it on, so a request reaching one of these is an
external-entity injection only when that flag is set.
"""

ENTITY_FLAGS = {'noent', 'replaceentities'}
"""
libxmljs options that make the parser resolve entities and load DTDs.
"""


REQUEST_ROOTS = {'req', 'request', 'ctx', 'context'}

REQUEST_PARTS = {'query', 'body', 'params', 'cookies', 'headers', 'param', 'url', 'originalurl', 'rawbody', 'querystring'}

FETCH_VERBS = {'get', 'post', 'put', 'patch', 'delete', 'del', 'head', 'request', 'fetch'}

FETCH_OWNERS = {'axios', 'http', 'https', 'got', 'superagent', 'needle', 'request', 'fetch', 'httpclient', 'client'}

TEMPLATE_OWNERS = {'ejs', 'pug', 'jade', 'handlebars', 'hbs', 'eta', 'dot', 'mustache', 'twig', 'swig', 'art', '_', 'lodash', 'underscore'}

DOM_SOURCES = {
    'location', 'location.href', 'location.search', 'location.hash', 'location.pathname', 'location.tostring',
    'document.url', 'document.documenturi', 'document.baseuri', 'document.referrer', 'document.cookie',
    'document.location', 'document.location.href', 'document.location.search', 'document.location.hash',
    'window.location', 'window.location.href', 'window.location.search', 'window.location.hash',
    'window.name',
}
"""
Member expressions, lower-cased, whose value an attacker controls.
"""

SOURCE_CALLS = {'getitem', 'getpropertyvalue'}
"""
`localStorage.getItem(...)`, `sessionStorage.getItem(...)`: the value kept
under a key an attacker may have written.
"""

STORAGE = {'localstorage', 'sessionstorage'}

RESPONSE_ROOTS = {'res', 'response', 'reply', 'ctx', 'context'}

XSS_BREAKS = {
    'dompurify.sanitize', 'sanitizehtml', 'sanitize_html', 'sanitize', 'escapehtml', 'escape_html', 'escape',
    'htmlescape', 'encodeuricomponent', 'encodeuri', 'he.encode', 'he.escape', 'validator.escape', '_.escape',
    'number', 'parseint', 'parsefloat', 'json.stringify', 'btoa', 'encodeuricomponent',
}
"""
Calls that make a value safe for a page. `toString` is not among them: it
returns the value unchanged, so it only passes taint on (`KEEPS`).
"""

URL_BREAKS = {'number', 'parseint', 'parsefloat', 'encodeuricomponent'}
"""
Calls that make a value safe to put inside a URL (not to start one).
"""

URL_ENCODERS = {'encodeuricomponent', 'encodeuri'}
"""
URL encoders. They are a real escape inside a URL, but they leave `'`,
`(`, `)` and `*` untouched, so they do not make a value safe inside an
XPath expression, an LDAP filter or a SQL string. For those contexts the
value is followed on through the encoder rather than treated as cleaned.
"""

STRUCTURAL = {'code', 'sql'}
"""
Sinks where the value lands inside a quoted expression — XPath, a
template, `eval`, SQL — and a URL encoder is not the right escape.
"""

KEEPS = {
    'string', 'trim', 'trimstart', 'trimend', 'tolowercase', 'touppercase', 'substr', 'substring', 'slice',
    'replace', 'replaceall', 'concat', 'split', 'join', 'padstart', 'padend', 'normalize', 'decodeuricomponent',
    'decodeuri', 'atob', 'tostring', 'at', 'repeat', 'tolocalelowercase', 'tolocaleuppercase',
}
"""
Calls that keep a value tainted (they shape text without making it safe).
"""

BREAKS_VALUE = {'length', 'indexof', 'includes', 'startswith', 'endswith', 'test', 'charcodeat', 'localecompare'}
"""
Calls or members that yield a safe value (a number or a boolean).
"""

GETTERS = {'get', 'getall', 'values', 'keys', 'entries', 'item', 'getitem', 'nextprop'}
"""
Readers of a tainted container (`URLSearchParams`, `URL.searchParams`,
storage) that keep the taint of what they return.
"""

GUARDS = {'includes', 'startswith', 'endswith', 'test', 'match', 'indexof', 'has'}


ASSIGN_SINKS = {'innerhtml': XSS, 'outerhtml': XSS, 'srcdoc': XSS}
"""
Properties that write their value into the page as markup.
"""

LOCATION_MEMBERS = {'href', 'pathname', 'search', 'hash', 'protocol', 'host', 'hostname'}

DB_HINT = re.compile(r'db|sql|conn|connection|pool|client|knex|sequelize|session|cursor', re.I)

NOT_DB = re.compile(r'xpath|dom|http|axios|fetch|url|element|\$', re.I)

INCIDENTAL_DB = re.compile(r'feedback|disconnect|carpool|poolside', re.I)

MAX_FINDINGS = 400

MAX_DEPTH = 400


class Token(NamedTuple):
    kind:  str
    value: str
    line:  int


Env = Dict[str, int]


COMMENT = re.compile(r'//[^\n]*|/\*.*?\*/', re.S)

TOKENIZER = re.compile(r'''
    (?P<space>\s+)
  | (?P<line_comment>//[^\n]*)
  | (?P<block_comment>/\*.*?\*/)
  | (?P<template>`(?:\\.|[^`\\$]|\$(?!\{)|\$\{(?:[^{}`]|\{[^{}]*\})*\})*`)
  | (?P<string>'(?:\\.|[^'\\\n])*'|"(?:\\.|[^"\\\n])*")
  | (?P<number>\.?\d[\w.]*)
  | (?P<name>[A-Za-z_$][\w$]*)
  | (?P<punct>\?\?=|\.\.\.|===|!==|\*\*=|<<=|>>>=|>>=|&&=|\|\|=|\?\.|=>|\+\+|--|<<|>>>|>>|<=|>=|==|!=|&&|\|\||\*\*|\?\?|[-+*/%&|^]=|[-+*/%=<>!~?:;,.()\[\]{}&|^@])
''', re.X | re.S)

REGEX = re.compile(r'/(?:\\.|\[(?:\\.|[^\]\\])*\]|[^/\\\n\[])+/[a-z]*', re.I)

BEFORE_REGEX = {'(', ',', '=', ':', '[', '!', '&', '|', '?', '{', '}', ';', '+', '-', '*', '%', '^', '~', '<', '>', '=>', '===', '!==', '==', '!=', '&&', '||', '**', '??', 'return', 'typeof', 'instanceof', 'in', 'of', 'new', 'delete', 'void', 'do', 'else', 'yield', 'await', 'case'}


def skip_string(text: str, start: int) -> int:
    """
    Index just past the quote that closes the string opening at `start`.
    """

    quote = text[start]
    at = start + 1

    while at < len(text):
        if text[at] == '\\':
            at += 2
            continue

        if text[at] == quote:
            return at + 1

        if text[at] == '\n':
            break

        at += 1

    raise ValueError('not readable JavaScript')


def skip_hole(text: str, start: int) -> int:
    """
    Index just past the `}` that closes a `${` hole whose body starts at
    `start`, with nested braces, strings and templates balanced so a brace
    in a deeper object or a string does not end the hole early.
    """

    at = start
    depth = 0

    while at < len(text):
        char = text[at]

        if char == '\\':
            at += 2
            continue

        if char == '{':
            depth += 1
        elif char == '}':
            if depth == 0:
                return at + 1

            depth -= 1
        elif char == '`':
            at = skip_template(text, at)
            continue
        elif char in '\'"':
            at = skip_string(text, at)
            continue

        at += 1

    raise ValueError('not readable JavaScript')


def skip_template(text: str, start: int) -> int:
    """
    Index just past the backtick that closes the template literal opening
    at `start`, with every `${...}` hole balanced however deeply it nests.
    """

    at = start + 1

    while at < len(text):
        char = text[at]

        if char == '\\':
            at += 2
            continue

        if char == '`':
            return at + 1

        if char == '$' and at + 1 < len(text) and text[at + 1] == '{':
            at = skip_hole(text, at + 2)
            continue

        at += 1

    raise ValueError('not readable JavaScript')


def tokenize(text: str) -> List[Token]:
    """
    The tokens of a script, comments dropped, template literals turned into
    a bracketed join of their parts so the pieces flow like `+`.

    Raises:
        ValueError: Something in it is not JavaScript.
    """

    out: List[Token] = []
    at = 0
    line = 1
    last = ''

    while at < len(text):
        if text[at] == '/' and last in BEFORE_REGEX or (text[at] == '/' and not last):
            regex = REGEX.match(text, at)

            if regex:
                line += regex.group(0).count('\n')
                at = regex.end()
                last = 'regex'
                continue

        match = TOKENIZER.match(text, at)

        if match is None:
            if text[at] == '`':
                end = skip_template(text, at)
                piece = text[at:end]
                out.extend(template_tokens(piece, line))
                line += piece.count('\n')
                at = end
                continue

            raise ValueError('not readable JavaScript')

        kind = match.lastgroup
        value = match.group(0)
        at = match.end()

        if kind in ('space', 'line_comment', 'block_comment'):
            line += value.count('\n')
            continue

        if kind == 'template':
            out.extend(template_tokens(value, line))
        elif kind == 'string':
            out.append(Token('string', value[1:-1], line))
        else:
            out.append(Token(kind, value, line))
            last = value

        line += value.count('\n')

    return out


def template_tokens(value: str, line: int) -> List[Token]:
    """
    A template literal as `( part . part … )`, each `${expr}` tokenised.
    The holes are found by balancing braces, so a `${...}` that holds a
    nested object, call or string is read whole rather than cut at its
    first inner brace.
    """

    body = value[1:-1]
    out = [Token('punct', '(', line)]
    at = 0
    first = True

    def part(token: Token) -> None:
        nonlocal first

        if not first:
            out.append(Token('punct', '+', token.line))

        first = False
        out.append(token)

    cursor = 0

    while cursor < len(body):
        if body[cursor] == '\\':
            cursor += 2
            continue

        if body[cursor] == '$' and cursor + 1 < len(body) and body[cursor + 1] == '{':
            close = skip_hole(body, cursor + 2)
            here = line + body.count('\n', 0, cursor)
            part(Token('string', body[at:cursor], here))
            out.append(Token('punct', '+', here))
            out.append(Token('punct', '(', here))
            out.extend(tokenize(body[cursor + 2:close - 1]))
            out.append(Token('punct', ')', here))
            first = False
            at = close
            cursor = close
            continue

        cursor += 1

    part(Token('string', body[at:], line + body.count('\n', 0, at)))
    out.append(Token('punct', ')', line + body.count('\n')))

    return out


Function = Tuple[int, int, str]


class Script:
    """
    One file: its tokens, and the weak uses of request data found in them.
    """

    def __init__(self, text: str):
        self.code = tokenize(text)
        self.ends = self.pairs()
        self.found: Dict[Tuple[int, int], Dict[str, Any]] = {}
        self.function = 'the module'
        self.request_vars: Set[str] = set()

    def pairs(self) -> Dict[int, int]:
        found: Dict[int, int] = {}
        waiting: List[int] = []
        closes = {')': '(', ']': '[', '}': '{'}

        for index, token in enumerate(self.code):
            if token.kind != 'punct':
                continue

            if token.value in '([{':
                waiting.append(index)

                if len(waiting) > MAX_DEPTH:
                    raise ValueError('nested too deep to read')
            elif token.value in closes:
                if not waiting or self.code[waiting[-1]].value != closes[token.value]:
                    raise ValueError('not readable JavaScript')

                found[waiting.pop()] = index

        if waiting:
            raise ValueError('not readable JavaScript')

        return found

    def run(self) -> List[Dict[str, Any]]:
        self.request_vars = set()
        self.walk(0, len(self.code), {})

        for start, end, name in self.functions():
            self.function = name
            self.request_vars = set()
            self.walk(start, end, self.parameters(start, name))

        return sorted(self.found.values(), key=lambda item: item['line'])

    def is_(self, index: int, *values: str) -> bool:
        return 0 <= index < len(self.code) and self.code[index].kind == 'punct' and self.code[index].value in values

    def word(self, index: int) -> str:
        return self.code[index].value if 0 <= index < len(self.code) and self.code[index].kind == 'name' else ''

    def functions(self) -> List[Function]:
        """
        Each function body: where it starts and ends, and a name for it.
        A body is followed on its own, so a value is tracked within it.
        """

        found: List[Function] = []

        for index, token in enumerate(self.code):
            name = ''
            body = -1

            if token.kind == 'name' and token.value == 'function':
                name = self.word(index + 1)
                opened = index + 2 if name else index + 1
                body = self.ends.get(self.ends.get(opened, -1) + 1, -1) if self.is_(opened, '(') else -1
                head = self.ends.get(opened, index) + 1 if self.is_(opened, '(') else index
                body = head if self.is_(head, '{') else -1
            elif self.is_(index, '=>'):
                name = self.arrow_name(index)
                body = index + 1 if self.is_(index + 1, '{') else -1

            if body >= 0 and self.is_(body, '{'):
                found.append((body + 1, self.ends[body], f'{name}()' if name else 'a function'))

        return found

    def arrow_name(self, arrow: int) -> str:
        """
        The name an arrow function was assigned to, if any.
        """

        head = arrow - 1

        if self.is_(head, ')'):
            head = [start for start, end in self.ends.items() if end == head]
            head = head[0] - 1 if head else arrow - 1

        if self.word(head) and self.is_(head - 1, '=') and self.word(head - 2):
            return self.word(head - 2)

        return ''

    def parameters(self, body: int, name: str) -> Env:
        """
        A handler's request parameter: the second name of `(req, res)` is the
        response, the first often the request. Only named here so a source
        like `req.query` is recognised; nothing is assumed tainted.
        """

        return {}

    def chain(self, start: int, end: int) -> int:
        """
        Where a value with its members, calls and indexes ends, a leading
        `new` and its constructor call included.
        """

        at = start + 1

        if self.word(start) == 'new' and at < end and self.code[at].kind == 'name':
            at += 1

        while at < end:
            if self.is_(at, '.', '?.') and (self.code[at + 1].kind == 'name' if at + 1 < end else False):
                at += 2
            elif self.is_(at, '(', '['):
                at = self.ends[at] + 1
            elif self.is_(at, '!'):
                at += 1
            else:
                break

        return at

    def dotted(self, start: int, stop: int) -> str:
        """
        The member path of a value, lower-cased, calls and indexes as `()`.
        """

        parts: List[str] = []
        at = start

        while at < stop:
            if self.code[at].kind == 'name':
                parts.append(self.code[at].value.lower())
                at += 1
            elif self.is_(at, '.', '?.'):
                at += 1
            elif self.is_(at, '('):
                parts.append('()')
                at = self.ends[at] + 1
            elif self.is_(at, '['):
                at = self.ends[at] + 1
            else:
                break

        return '.'.join(part for part in parts if part != '()')

    def fixed_target(self, start: int, end: int) -> bool:
        """
        A redirect whose leading string literal pins the host or keeps it on
        this site, so the request data after it can choose only the path or
        the query, not where it goes. A lead of only slashes or backslashes
        (`//`, `/\\`), a bare scheme (`https:`) or a scheme with no host yet
        does not count, since those let the tainted part supply the host.
        """

        while start < end and self.is_(start, '('):
            start += 1

        if start >= end or self.code[start].kind != 'string':
            return False

        lead = self.code[start].value

        return bool(re.match(r'\s*[a-z][a-z0-9+.-]*://[^/\s\\]', lead, re.I) or re.match(r'/[^/\\]', lead))

    def taint(self, start: int, end: int, env: Env, context: str = '') -> Optional[int]:
        """
        The line the request data in this value came from, if any. The
        `context` is the kind of sink the value flows to, so a sanitiser
        that only fits some sinks (a URL encoder) is not credited elsewhere.
        """

        while start < end and (self.is_(start, '(') and self.ends[start] == end - 1):
            start, end = start + 1, end - 1

        while start < end and (self.is_(start, '!', '+', '-', '~') or self.word(start) in ('await', 'typeof', 'void')):
            start += 1

        if start >= end:
            return None

        if (ternary := self.top(start, end, {'?'})) > 0:
            colon = self.top(ternary + 1, end, {':'})

            if colon > 0:
                return self.taint(ternary + 1, colon, env, context) or self.taint(colon + 1, end, env, context)

        for sign in ({'||', '??', '&&'}, {'+'}):
            if self.top(start, end, sign) > 0:
                return self.any_part(start, end, sign, env, context)

        if self.top(start, end, {'==', '===', '!=', '!==', '<', '>', '<=', '>=', 'instanceof'}) > 0:
            return None

        token = self.code[start]

        if token.kind in ('string', 'number', 'regex'):
            return None

        if token.kind == 'name':
            return self.chain_taint(start, end, env, context)

        if self.is_(start, '(', '['):
            return self.any(start + 1, self.ends[start], env, context)

        return None

    def chain_taint(self, start: int, end: int, env: Env, context: str = '') -> Optional[int]:
        """
        Request data in a value with its members, calls and indexes. A
        source at any point of the chain (`location.hash`, `req.query.id`,
        `new URLSearchParams(location.search)`) taints it; a call that keeps
        text (`.trim()`, `.slice()`) keeps it; a sanitiser, a conversion or
        an unknown function drops it.
        """

        line: Optional[int] = None
        here = self.code[start].line
        at = start
        new = self.word(at) == 'new'

        if new:
            at += 1

        if at >= end or self.code[at].kind != 'name':
            return None

        base = self.code[at].value
        low = base.lower()
        at += 1

        if not new and base in env:
            line = env[base]

        if low in DOM_SOURCES:
            line = line or here

        if new and self.is_(at, '('):
            argument = self.any(at + 1, self.ends[at], env, context)

            if low in ('urlsearchparams', 'url') and argument is not None:
                line = argument

            at = self.ends[at] + 1

        path = low

        while at < end:
            if self.is_(at, '.', '?.') and at + 1 < end and self.code[at + 1].kind == 'name':
                member = self.code[at + 1].value.lower()
                at += 2

                if self.is_(at, '('):
                    close = self.ends[at]

                    if member in URL_ENCODERS and context in STRUCTURAL:
                        line = line if line is not None else self.any(at + 1, close, env, context)
                    elif member in XSS_BREAKS or member in URL_BREAKS or member in BREAKS_VALUE:
                        line = None
                    elif member in SOURCE_CALLS and base.lower() in STORAGE:
                        line = line or here
                    elif member in KEEPS or member in GETTERS:
                        line = line if line is not None else self.any(at + 1, close, env, context)
                    else:
                        line = None

                    at = close + 1
                else:
                    path = f'{path}.{member}'

                    if path in DOM_SOURCES or (path.split('.')[0] in REQUEST_ROOTS and member in REQUEST_PARTS) or (path.split('.', 1)[0] in REQUEST_ROOTS and path.split('.')[1] in REQUEST_PARTS if '.' in path else False):
                        line = line or here
            elif self.is_(at, '('):
                close = self.ends[at]

                if low in URL_ENCODERS and context in STRUCTURAL:
                    line = line if line is not None else self.any(at + 1, close, env, context)
                elif low in XSS_BREAKS or low in URL_BREAKS:
                    line = None
                elif low in KEEPS or low in GETTERS:
                    line = line if line is not None else self.any(at + 1, close, env, context)
                elif not new:
                    line = None

                at = close + 1
            elif self.is_(at, '['):
                at = self.ends[at] + 1
            else:
                break

        head = path.split('.')

        if len(head) > 1 and head[0] in REQUEST_ROOTS and head[1] in REQUEST_PARTS:
            line = line or here

        return line

    def request_rooted(self, start: int, end: int) -> bool:
        """
        Whether server request data (`req.query.url`, `request.body.target`)
        appears anywhere in the value, read straight from the request object
        and not through a browser source. Used for server-side request
        forgery, where only a value whose host the request can choose is a
        finding: `fetch(req.query.url)` and `fetch('http://' + req.query.host)`
        are, a browser source is not, and a fixed host with only the path
        tainted (`fetch('https://api/' + id)`) is left to `fixed_target`. A
        request part reached through a local variable is not followed here.
        """

        at = start

        while at < end:
            if (self.code[at].kind == 'name' and self.code[at].value.lower() in REQUEST_ROOTS
                    and self.is_(at + 1, '.') and at + 2 < end
                    and self.code[at + 2].kind == 'name' and self.code[at + 2].value.lower() in REQUEST_PARTS):
                return True

            at += 1

        return False

    def request_carrier(self, start: int, end: int) -> bool:
        """
        Whether the value names a local variable this function already took
        server request data into (`const u = req.query.url; fetch(u)`), so a
        request-controlled address reached through one hop is a finding too.
        A browser source is never recorded, so it is not carried here.
        """

        at = start

        while at < end:
            if self.code[at].kind == 'name' and not self.is_(at - 1, '.', '?.') and self.code[at].value in self.request_vars:
                return True

            at += 1

        return False

    def sanitised(self, start: int, stop: int, context: str) -> bool:
        path = self.dotted(start, stop)

        if context == 'html':
            breaks = XSS_BREAKS
        elif context in STRUCTURAL:
            breaks = URL_BREAKS - URL_ENCODERS
        else:
            breaks = URL_BREAKS

        return any(name in breaks for name in re.findall(r'[a-z_$][\w$]*', path))

    def any(self, start: int, end: int, env: Env, context: str = '') -> Optional[int]:
        parts = self.commas(start, end)

        return next((line for a, b in parts if (line := self.taint(a, b, env, context)) is not None), None)

    def any_part(self, start: int, end: int, signs: FrozenSet[str], env: Env, context: str = '') -> Optional[int]:
        for a, b in self.split(start, end, signs):
            if (line := self.taint(a, b, env, context)) is not None:
                return line

        return None

    def commas(self, start: int, end: int) -> List[Tuple[int, int]]:
        return self.split(start, end, {','})

    def split(self, start: int, end: int, signs: FrozenSet[str]) -> List[Tuple[int, int]]:
        out: List[Tuple[int, int]] = []
        begin = start
        at = start

        while at < end:
            if self.is_(at, '(', '[', '{'):
                at = self.ends[at] + 1
                continue

            token = self.code[at]

            if token.kind == 'punct' and token.value in signs:
                out.append((begin, at))
                begin = at + 1

            at += 1

        out.append((begin, end))

        return out

    def top(self, start: int, end: int, signs: FrozenSet[str]) -> int:
        at = start

        while at < end:
            if self.is_(at, '(', '[', '{'):
                at = self.ends[at] + 1
                continue

            token = self.code[at]

            if (token.kind == 'punct' and token.value in signs) or (token.kind == 'name' and token.value in signs):
                return at

            at += 1

        return -1

    def statements(self, start: int, end: int) -> List[Tuple[int, int]]:
        return [part for part in self.split(start, end, {';'}) if part[1] > part[0]]

    def walk(self, start: int, end: int, env: Env) -> None:
        for begin, stop in self.statements(start, end):
            self.statement(begin, stop, env)

    def statement(self, start: int, end: int, env: Env) -> None:
        at = start

        while at < end:
            if self.is_(at, '{'):
                self.walk(at + 1, self.ends[at], env)
                at = self.ends[at] + 1
                continue

            if self.is_(at, '(', '['):
                self.scan(at + 1, self.ends[at], env)
                at = self.ends[at] + 1
                continue

            at += 1

        self.scan(start, end, env)
        self.assignment(start, end, env)

    def scan(self, start: int, end: int, env: Env) -> None:
        """
        Check every call and assignment-sink of an expression.
        """

        at = start

        while at < end:
            if self.is_(at, '{'):
                at = self.ends[at] + 1
                continue

            if self.code[at].kind == 'name':
                stop = self.chain(at, end)
                self.check_member_assign(at, stop, end, env)

                place = at

                while place < stop:
                    opened = self.call_open(place, stop)

                    if opened < 0 or opened >= stop:
                        break

                    self.check_call(at, opened, env)
                    place = self.ends[opened] + 1
                    place = place + 1 if self.is_(place, '.', '?.') else place

                at = max(stop, at + 1)
                continue

            at += 1

    def check_member_assign(self, start: int, stop: int, end: int, env: Env) -> None:
        """
        `node.innerHTML = value` and `location.href = value`.
        """

        if not self.is_(stop, '=', '+=', '||=', '&&=', '??=') or self.is_(stop, '==', '===') or self.is_(stop + 1, '='):
            return

        members = self.dotted(start, stop).rsplit('.', 1)
        tail = members[-1]
        root = members[0] if len(members) > 1 else ''
        value = self.commas(stop + 1, self.top(stop + 1, end, {';'}) if self.top(stop + 1, end, {';'}) > 0 else end)[0]
        kind: Optional[Kind] = None
        context = 'html'

        if tail in ASSIGN_SINKS:
            kind, context = ASSIGN_SINKS[tail], 'html'
        elif tail == 'location' or (root.endswith('location') and tail in LOCATION_MEMBERS) or (len(members) == 1 and tail == 'location'):
            kind, context = REDIRECT, 'url'
        elif self.dotted(start, stop) in ('location', 'window.location', 'document.location'):
            kind, context = REDIRECT, 'url'

        if kind is None:
            return

        if kind is REDIRECT and self.fixed_target(value[0], value[1]):
            return

        line = next((found for a, b in self.split(value[0], value[1], {'+'}) if (found := self.taint(a, b, env, context)) is not None and not self.sanitised(a, b, context)), None)

        if line is not None:
            self.record(kind, self.code[start].line, line)

    def check_call(self, start: int, opened: int, env: Env) -> None:
        """
        One call, at the `(` `opened`, with `start` the root of its chain:
        report it when it receives request data it must not.
        """

        if self.ends.get(opened, -1) <= opened:
            return

        close = self.ends[opened]
        name = self.word(opened - 1).lower() if opened > start else ''
        path = self.dotted(start, opened)
        members = path.rsplit('.', 2)
        root = members[0]
        owner = members[-2] if len(members) > 1 else ''
        kind: Optional[Kind] = None
        index = 0
        context = 'code'

        if path in ('eval',) or name == 'eval':
            kind, index, context = CODE, 0, 'code'
        elif self.word(start) == 'new' and self.word(start + 1) == 'Function':
            kind, index, context = CODE, -1, 'code'
        elif name in ('settimeout', 'setinterval'):
            # Only the string form runs as code; a function first argument
            # carries no string taint, so the taint check below skips it.
            kind, index, context = CODE, 0, 'code'
        elif name in ('exec', 'execsync') and ('child_process' in path or owner in ('child_process', 'cp') or root in ('exec', 'execsync')):
            kind, index, context = COMMAND, 0, 'shell'
        elif name == 'redirect' and root in RESPONSE_ROOTS:
            kind, index, context = REDIRECT, -1, 'url'
        elif name in ('send', 'write', 'end') and root in RESPONSE_ROOTS and name != 'end':
            kind, index, context = XSS, 0, 'html'
        elif name == 'sendfile' and root in RESPONSE_ROOTS:
            kind, index, context = READ, 0, 'path'
        elif name in ('readfile', 'readfilesync', 'createreadstream') and (owner in ('fs', 'fsp', 'fspromises') or root == 'fs'):
            kind, index, context = READ, 0, 'path'
        elif name in ('write', 'writeln') and owner == 'document':
            kind, index, context = XSS, 0, 'html'
        elif name == 'insertadjacenthtml':
            kind, index, context = XSS, 1, 'html'
        elif name in ('html', 'append', 'prepend', 'after', 'before') and self.looks_jquery(start, opened):
            kind, index, context = XSS, 0, 'html'
        elif name in ('assign', 'replace') and owner.endswith('location'):
            kind, index, context = REDIRECT, 0, 'url'
        elif name == 'open' and (root in ('window', 'self', 'top') or path == 'open'):
            kind, index, context = REDIRECT, 0, 'url'
        elif name in ('query', 'raw') and DB_HINT.search(owner) and DB_HINT.search(INCIDENTAL_DB.sub('', owner)) and not NOT_DB.search(path):
            kind, index, context = SQL, 0, 'sql'
        elif name == 'fetch' or path in FETCH_OWNERS or (name in FETCH_VERBS and (owner in FETCH_OWNERS or root in FETCH_OWNERS)):
            kind, index, context = FETCH, 0, 'url'
        elif name == 'unserialize':
            kind, index, context = UNPACK, 0, 'code'
        elif name == 'renderstring' or (name in ('render', 'compile', 'template', 'compilestring') and owner in TEMPLATE_OWNERS):
            kind, index, context = TEMPLATE, 0, 'code'
        elif name in XML_PARSERS and self.entities(opened + 1, close):
            kind, index, context = XXE, 0, 'code'
        elif name == 'evaluate' and owner == 'document':
            kind, index, context = XPATH, 0, 'code'
        elif name in ('select', 'select1') and owner == 'xpath':
            kind, index, context = XPATH, 0, 'code'

        if kind is None:
            return

        arguments = self.commas(opened + 1, close)

        if not arguments or arguments[0][1] <= arguments[0][0]:
            return

        chosen = arguments[index] if -len(arguments) <= index < len(arguments) else arguments[0]

        if kind is FETCH and (self.fixed_target(chosen[0], chosen[1]) or not (self.request_rooted(chosen[0], chosen[1]) or self.request_carrier(chosen[0], chosen[1]))):
            return

        if kind is REDIRECT and self.fixed_target(chosen[0], chosen[1]):
            return

        line = next((found for a, b in self.split(chosen[0], chosen[1], {'+'}) if (found := self.taint(a, b, env, context)) is not None and not self.sanitised(a, b, context)), None)

        if line is not None:
            self.record(kind, self.code[start].line, line)

    def entities(self, start: int, end: int) -> bool:
        """
        True when a libxmljs options object between `start` and `end` turns
        on entity resolution: a `noent` or `replaceEntities` key set to a
        truthy literal. A missing flag, or one set to `false` or `0`, is the
        safe default and does not count.
        """

        at = start

        while at < end:
            if self.code[at].kind == 'name' and self.code[at].value.lower() in ENTITY_FLAGS and self.is_(at + 1, ':') and at + 2 < end:
                token = self.code[at + 2]

                if token.value.lower() == 'true' or (token.kind == 'number' and token.value.rstrip('n.0') not in ('', '0x', '0o', '0b')):
                    return True

            at += 1

        return False

    def call_open(self, start: int, end: int) -> int:
        """
        The index of the `(` that calls the member path at `start`, or -1.
        """

        at = start

        while at < end:
            if self.code[at].kind == 'name' or self.is_(at, '.', '?.'):
                at += 1
            elif self.is_(at, '('):
                return at
            else:
                break

        return -1

    def looks_jquery(self, start: int, opened: int) -> bool:
        """
        Whether the receiver of `.html(...)` is a jQuery object (`$(...)`
        or a `$`-named variable), not an arbitrary object.
        """

        head = self.dotted(start, opened)

        return head.startswith('$') or head.startswith('jquery') or '.$' in head or head[:1] == '$'

    def assignment(self, start: int, end: int, env: Env) -> None:
        """
        Take request data into a plain variable so a later use sees it.
        """

        declare = self.word(start) in ('const', 'let', 'var')
        head = start + 1 if declare else start

        if self.is_(head, '{', '['):
            self.destructure(head, end, env)

            return

        name = self.word(head)

        if not name:
            return

        sign = self.top(head + 1, end, {'=', '+=', '||=', '&&=', '??='})

        if sign < 0 or not self.is_(sign, '=', '+=', '||=', '&&=', '??=') or self.is_(sign + 1, '='):
            return

        if self.chain(head, sign) != sign:
            return

        value = (sign + 1, self.top(sign + 1, end, {';'}) if self.top(sign + 1, end, {';'}) > 0 else end)
        line = self.taint(value[0], value[1], env)

        if line is not None:
            env[name] = line

            if self.request_rooted(value[0], value[1]):
                self.request_vars.add(name)
            else:
                self.request_vars.discard(name)
        elif self.code[sign].value == '=':
            env.pop(name, None)
            self.request_vars.discard(name)

    def destructure(self, start: int, end: int, env: Env) -> None:
        """
        `const { query } = req` taints `query`; `const [a] = req.params`
        taints `a`.
        """

        close = self.ends[start]
        sign = close + 1

        if not self.is_(sign, '='):
            return

        source = self.taint(sign + 1, self.top(sign + 1, end, {';'}) if self.top(sign + 1, end, {';'}) > 0 else end, env)
        root = self.dotted(sign + 1, self.chain(sign + 1, end)) if sign + 1 < end and self.code[sign + 1].kind == 'name' else ''
        request = root.split('.', 1)[0] in REQUEST_ROOTS

        if source is None and not request:
            return

        line = source if source is not None else self.code[sign + 1].line
        rooted = request or self.request_rooted(sign + 1, self.top(sign + 1, end, {';'}) if self.top(sign + 1, end, {';'}) > 0 else end)

        for at in range(start + 1, close):
            if self.code[at].kind == 'name' and not self.is_(at - 1, '.'):
                name = self.code[at].value

                if request and name.lower() in REQUEST_PARTS or source is not None:
                    env[name] = line

                    if rooted:
                        self.request_vars.add(name)
                    else:
                        self.request_vars.discard(name)

    def record(self, kind: Kind, line: int, source: int) -> None:
        if len(self.found) < MAX_FINDINGS:
            self.found.setdefault((line, id(kind)), {'kind': kind, 'line': line, 'source': source, 'call': kind.title, 'function': self.function})


def js_flows(text: str) -> List[Dict[str, Any]]:
    """
    Request data that reaches a dangerous call or assignment, in line order.

    Raises:
        ValueError: The text is not JavaScript this can read.
    """

    try:
        return Script(text).run()
    except (ValueError, RecursionError, IndexError, KeyError) as error:
        raise ValueError('not readable JavaScript') from error
