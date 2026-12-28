"""
Data flow in PHP source (`docs/guides/findings.md`, "Source code"): what a
request brings, followed inside each function, method and page to a call
that must not receive it as is. The code is read as text, never run.

A call like `helper($_GET['q'])` to a plain function the file defines at
top level walks `helper`'s own body with its matching parameter seeded,
the same cross-function follow `pyflow.py` does for Python; a method call
(`$this->foo(...)`), one passed through `...$args`, or one into a function
defined more than once, is not followed.

As with Python, it reports only what it can follow. A value remembers
which uses an escape made safe: `htmlspecialchars` clears it for the page
but not for SQL. A conversion, a check against allowed values or an
unknown function drops it, so a weakness that spans more than this is
missed rather than guessed.
"""

import re

from typing import Any, Dict, FrozenSet, List, NamedTuple, Optional, Tuple

from app.core.findings.formats.pyflow import CODE, FETCH, MAX_PROPAGATION_DEPTH, READ, REDIRECT, SQL, TEMPLATE, Kind


COMMAND = Kind('Command injection in source code', 'CWE-78', 'high', 'Do not build a shell command from input. If one is needed, pass every value through `escapeshellarg`.')

UNPACK = Kind('Unsafe deserialization in source code', 'CWE-502', 'high', 'Use `json_decode`, or call `unserialize` with `allowed_classes` set to false.')

INCLUDE = Kind('File inclusion in source code', 'CWE-98', 'high', 'Choose the file from a fixed list of names, never from the text of the request.')

XSS = Kind('Cross-site scripting in source code', 'CWE-79', 'medium', 'Pass the value through `htmlspecialchars` with `ENT_QUOTES` where it is written into the page.')

XXE = Kind('XML external entity injection in source code', 'CWE-611', 'high', 'Parse untrusted XML without `LIBXML_NOENT` or `LIBXML_DTDLOAD`; leave entity substitution and DTD loading off.')

LDAP = Kind('LDAP injection in source code', 'CWE-90', 'high', 'Escape the value for the LDAP filter with `ldap_escape($value, "", LDAP_ESCAPE_FILTER)`, or look the entry up by a fixed attribute instead of building the filter from the request.')

XPATH = Kind('XPath injection in source code', 'CWE-643', 'high', 'Do not build the XPath expression from the request; keep the query fixed and bind the value, or match it against a known set first.')

ENTITY_FLAGS = {'libxml_noent', 'libxml_dtdload'}
"""
The `libxml` options that turn on entity substitution or DTD loading, so
untrusted XML can pull in a file or a URL.
"""

NOWHERE: FrozenSet[Kind] = frozenset()

BROWSER_ONLY = frozenset({XSS, REDIRECT})
"""
Uses that need a victim's browser to send the value, which it cannot do
for a cookie, a header or a request body of another site.
"""

SOURCES: Dict[str, FrozenSet[Kind]] = {'$_GET': NOWHERE, '$_POST': NOWHERE, '$_REQUEST': NOWHERE, '$_COOKIE': BROWSER_ONLY}

SERVER = {'QUERY_STRING': frozenset({XSS}), 'REQUEST_URI': BROWSER_ONLY, 'PATH_INFO': NOWHERE, 'PHP_SELF': frozenset({REDIRECT})}

KEEPS = {
    'trim', 'ltrim', 'rtrim', 'strval', 'strtolower', 'strtoupper', 'ucfirst', 'lcfirst', 'ucwords', 'mb_strtolower', 'mb_strtoupper',
    'urldecode', 'rawurldecode', 'base64_decode', 'stripslashes', 'html_entity_decode', 'htmlspecialchars_decode', 'nl2br', 'sprintf',
    'implode', 'join', 'explode', 'substr', 'mb_substr', 'json_decode', 'array_merge', 'array_values', 'array_filter', 'array_unique',
    'array_shift', 'array_pop', 'reset', 'end', 'current', 'iconv', 'utf8_encode', 'utf8_decode', 'mb_convert_encoding', 'wp_unslash',
    'array', 'realpath', 'strrev', 'str_pad', 'vsprintf', 'str_replace', 'str_ireplace', 'substr_replace', 'strtr',
}

ESCAPES: Dict[str, FrozenSet[Kind]] = {
    **dict.fromkeys(('htmlspecialchars', 'htmlentities', 'strip_tags', 'esc_html', 'esc_attr', 'esc_url', 'esc_js', 'esc_textarea', 'wp_kses', 'wp_kses_post', 'sanitize_text_field'), frozenset({XSS})),
    **dict.fromkeys(('mysqli_real_escape_string', 'mysql_real_escape_string', 'mysql_escape_string', 'mysqli_escape_string', 'addslashes', 'pg_escape_string', 'pg_escape_literal', 'pg_escape_identifier', 'sqlite_escape_string', 'real_escape_string', 'escape_string', 'quote', 'esc_sql'), frozenset({SQL})),
    **dict.fromkeys(('escapeshellarg', 'escapeshellcmd'), frozenset({COMMAND})),
    'basename': frozenset({READ, INCLUDE}),
}

GUARDS = {'in_array', 'array_key_exists', 'ctype_digit', 'ctype_alnum', 'ctype_alpha', 'ctype_xdigit', 'is_numeric', 'is_int', 'preg_match', 'filter_var', 'checkdate', 'wp_verify_nonce', 'hash_equals'}

SHAPE_FILTERS = {'filter_validate_url', 'filter_validate_ip', 'filter_validate_domain', 'filter_validate_mac'}
"""
`filter_var` filters that confirm the shape of a URL, host or address but
leave a string an attacker still steers: a valid URL may still name an
internal host (request forgery), another site (open redirect) or carry a
quote into a query, so they clear nothing.
"""

CALLS: Dict[str, Tuple[Kind, int]] = {
    'mysql_query': (SQL, 0), 'mysqli_query': (SQL, 1), 'mysqli_multi_query': (SQL, 1), 'mysqli_real_query': (SQL, 1), 'mysqli_prepare': (SQL, 1), 'pg_query': (SQL, -1), 'sqlite_query': (SQL, -1), 'mssql_query': (SQL, 0), 'sqlsrv_query': (SQL, 1),
    'system': (COMMAND, 0), 'exec': (COMMAND, 0), 'shell_exec': (COMMAND, 0), 'passthru': (COMMAND, 0), 'popen': (COMMAND, 0), 'proc_open': (COMMAND, 0),
    'eval': (CODE, 0), 'assert': (CODE, 0), 'create_function': (CODE, 1),
    'unserialize': (UNPACK, 0), 'maybe_unserialize': (UNPACK, 0),
    'file_get_contents': (READ, 0), 'fopen': (READ, 0), 'readfile': (READ, 0), 'file': (READ, 0), 'unlink': (READ, 0), 'show_source': (READ, 0), 'highlight_file': (READ, 0), 'file_put_contents': (READ, 0), 'move_uploaded_file': (READ, 1), 'copy': (READ, 0), 'parse_ini_file': (READ, 0), 'simplexml_load_file': (READ, 0),
    'curl_init': (FETCH, 0), 'wp_remote_get': (FETCH, 0), 'wp_remote_post': (FETCH, 0), 'wp_remote_request': (FETCH, 0), 'fsockopen': (FETCH, 0), 'get_headers': (FETCH, 0),
    'wp_redirect': (REDIRECT, 0),
    'ldap_search': (LDAP, 2), 'ldap_list': (LDAP, 2), 'ldap_read': (LDAP, 2),
}

METHODS = {'query', 'exec', 'multi_query', 'real_query', 'prepare', 'get_results', 'get_row', 'get_var', 'get_col'}

NOT_A_DATABASE = re.compile(r'xpath|dom|client|http|redis|curl|solr|elastic', re.I)

WRITES = {'echo', 'print'}

INCLUDES = {'include', 'include_once', 'require', 'require_once'}

LEAVES = {'return', 'exit', 'die', 'throw', 'wp_die', 'goto'}

ASSIGNS = {'=', '.=', '??='}

COMPARES = {'==', '===', '!=', '!==', '<>', '<', '>', '<=', '>=', '<=>', '&&', '||', '!', 'instanceof', 'and', 'or', 'xor'}

EQUALITIES = {'==', '===', '!=', '!=='}
"""
The operators that compare a guard call or a value against a fixed result.
"""

SUMS = {'+', '-', '*', '/', '%', '**', '|', '^', '<<', '>>'}

CASTS = re.compile(r'\(\s*(int|integer|float|double|bool|boolean|string|array|object|unset|binary)\s*\)', re.I)

TOKEN = re.compile(r'''
    (?P<space>\s+|\#(?!\[)[^\n]*?(?=\?>|\n|\Z)|//[^\n]*?(?=\?>|\n|\Z)|/\*.*?\*/)
  | (?P<close>\?>\n?)
  | (?P<heredoc><<<[ \t]*(?P<mark>["']?)(?P<label>[A-Za-z_]\w*)(?P=mark)\r?\n)
  | (?P<var>\$[A-Za-z_\x80-\uffff][\w\x80-\uffff]*)
  | (?P<name>\\?[A-Za-z_\x80-\uffff][\w\x80-\uffff]*(?:\\[A-Za-z_\x80-\uffff][\w\x80-\uffff]*)*)
  | (?P<num>\d[\w.]*|\.\d+)
  | (?P<single>'(?:[^'\\]|\\.)*')
  | (?P<double>"(?:[^"\\]|\\.)*")
  | (?P<tick>`(?:[^`\\]|\\.)*`)
  | (?P<op>\?\?=|<=>|===|!==|\*\*=|\.\.\.|<<=|>>=|\?->|->|::|=>|\?\?|==|!=|<>|<=|>=|&&|\|\||\+\+|--|[-+*/.%&|^]=|\*\*|<<|>>|[-+*/%=<>!.,;:?@&|^~()\[\]{}$\#\\])
''', re.X | re.S)

INSIDE = re.compile(r'\{(?=\$)|\$\{|\$([A-Za-z_]\w*)(?:\[(?:\'?([\w-]+)\'?|(\$\w+))\]|->([A-Za-z_]\w*))?')


class Token(NamedTuple):
    kind:  str
    value: str
    line:  int


class Piece(NamedTuple):
    """
    Request data in a value: the line it was read on, and the uses an
    escape or its place in the text made safe.
    """

    line: int
    safe: FrozenSet[Kind]


Pieces = FrozenSet[Piece]

Env = Dict[str, Pieces]

NONE: Pieces = frozenset()


def text_tokens(text: str, line: int) -> List[Token]:
    """
    A double-quoted text as the joined parts it stands for.
    """

    out = [Token('op', '(', line)]
    at = 0

    def literal(value: str, where: int) -> None:
        if len(out) > 1:
            out.append(Token('op', '.', where))

        out.append(Token('str', value, where))

    while True:
        match = INSIDE.search(text, at)

        while match and (len(text[:match.start()]) - len(text[:match.start()].rstrip('\\'))) % 2:
            match = INSIDE.search(text, match.end())

        if match is None:
            break

        here = line + text.count('\n', 0, match.start())
        literal(text[at:match.start()], here)
        out.extend((Token('op', '.', here), Token('op', '(', here)))

        if match.group(1):
            out.append(Token('var', f'${match.group(1)}', here))

            if match.group(2) or match.group(3):
                key = Token('str', match.group(2), here) if match.group(2) else Token('var', match.group(3), here)
                out.extend((Token('op', '[', here), key, Token('op', ']', here)))
            elif match.group(4):
                out.extend((Token('op', '->', here), Token('name', match.group(4), here)))

            at = match.end()
        else:
            depth, end = 1, match.end()

            while end < len(text) and depth:
                depth += {'{': 1, '}': -1}.get(text[end], 0)
                end += 1

            inner = text[match.end():end - 1]
            out.extend(code_tokens(inner if match.group(0) == '{' else f'${inner}', here)[0])
            at = end

        out.append(Token('op', ')', here))

    literal(text[at:], line + text.count('\n', 0, at))
    out.append(Token('op', ')', line))

    return out


def code_tokens(text: str, line: int, at: int = 0) -> Tuple[List[Token], int, int]:
    """
    The tokens of PHP code up to its closing tag, where they end and on
    which line.

    Raises:
        ValueError: Something in it is not PHP.
    """

    out: List[Token] = []

    while at < len(text):
        cast = CASTS.match(text, at)

        if cast:
            out.append(Token('cast', cast.group(1).lower(), line))
            line += cast.group(0).count('\n')
            at = cast.end()
            continue

        match = TOKEN.match(text, at)

        if match is None:
            raise ValueError('not readable PHP')

        kind = match.lastgroup if match.lastgroup not in ('mark', 'label') else 'heredoc'
        value = match.group(0)
        at = match.end()

        if match.group('close'):
            out.append(Token('op', ';', line))

            return out, at, line + value.count('\n')

        if match.group('heredoc'):
            end = re.compile(rf'^[ \t]*{match.group("label")}\b', re.M).search(text, at)

            if end is None:
                raise ValueError('not readable PHP')

            body = text[at:end.start()]
            out.extend([Token('str', body, line)] if match.group('mark') == "'" else text_tokens(body, line + 1))
            value += body
            at = end.end()
        elif kind == 'single':
            out.append(Token('str', value[1:-1], line))
        elif kind == 'double':
            out.extend(text_tokens(value[1:-1], line))
        elif kind == 'tick':
            out.extend([Token('name', 'shell_exec', line), *text_tokens(value[1:-1], line)])
        elif kind != 'space':
            out.append(Token(kind or 'op', value.lstrip('\\') if kind == 'name' else value, line))

        line += value.count('\n')

    return out, at, line


def tokens(text: str) -> List[Token]:
    """
    The code of a page, without the markup around it.
    """

    out: List[Token] = []
    at, line = 0, 1
    start = re.compile(r'<\?(php\b|=)', re.I)

    while (match := start.search(text, at)) is not None:
        line += text.count('\n', at, match.end())

        if match.group(1) == '=':
            out.append(Token('name', 'echo', line))

        found, at, line = code_tokens(text, line, match.end())
        out.extend(found)

    return out


def pairs(code: List[Token]) -> Dict[int, int]:
    """
    Where each bracket closes.

    Raises:
        ValueError: One never does.
    """

    found: Dict[int, int] = {}
    waiting: List[int] = []
    closes = {')': '(', ']': '[', '}': '{'}

    for index, token in enumerate(code):
        if token.kind != 'op':
            continue

        if token.value in '([{':
            waiting.append(index)
        elif token.value in closes:
            if not waiting or code[waiting[-1]].value != closes[token.value]:
                raise ValueError('not readable PHP')

            found[waiting.pop()] = index

    if waiting:
        raise ValueError('not readable PHP')

    return found


def placed(lead: str, pieces: Pieces) -> Pieces:
    """
    Pieces after a written-out beginning: behind a host they cannot choose
    where an address leads, behind a path not which site it is on.
    """

    if re.match(r'\s*[a-z][a-z0-9+.-]*://[^/\s]', lead, re.I):
        fixed = frozenset({READ, INCLUDE, FETCH, REDIRECT})
    elif lead.strip() and lead.strip() not in ('/', '//', '\\') and not re.match(r'\s*[a-z][a-z0-9+.-]*:/*\s*$', lead, re.I):
        fixed = frozenset({FETCH, REDIRECT})
    else:
        return pieces

    return frozenset(Piece(item.line, item.safe | fixed) for item in pieces)


def php_anchored(pattern: str) -> bool:
    """
    A `preg_match` pattern that pins the end of the value, so what it clears
    is the whole value and not only its start. An unanchored pattern
    (`/^[a-z]+/`) leaves the rest under the attacker's control.
    """

    closer = {'(': ')', '{': '}', '[': ']', '<': '>'}.get(pattern[:1], pattern[:1])
    close = pattern.rfind(closer)

    if not closer or close < 1:
        return False

    body = pattern[1:close]

    return body.endswith(('\\z', '\\Z')) or (body.endswith('$') and not body.endswith('\\$'))


class Page:
    """
    One file: its tokens, and the weak calls found in them.
    """

    def __init__(self, text: str):
        self.code = tokens(text)
        self.ends = pairs(self.code)
        self.found: Dict[Tuple[int, Kind], Dict[str, Any]] = {}
        self.function = ''
        self.inner: List[Tuple[str, int, int]] = []
        self.bodies: Dict[int, int] = {}
        self.data = any(token.kind == 'str' and re.match(r'\s*content-type:\s*(application/json|text/plain|text/csv|image/)', token.value, re.I) for token in self.code)
        self.functions_by_name: Dict[str, Tuple[int, int, List[Optional[str]]]] = {}
        self.visiting: set = set()
        self.depth = 0

        classes: List[int] = []
        ambiguous: set = set()

        for index, token in enumerate(self.code):
            while classes and index >= classes[-1]:
                classes.pop()

            word = token.value.lower() if token.kind == 'name' else ''

            if word in ('class', 'interface', 'trait', 'enum') and not self.is_(index - 1, '->', '::'):
                at = index + 1

                while at < len(self.code) and not self.is_(at, '{', ';'):
                    at = self.ends[at] if self.is_(at, '(') else at + 1

                if self.is_(at, '{'):
                    classes.append(self.ends[at])
            elif word == 'function' and not self.is_(index - 1, '->', '::'):
                declared = self.declare(index)

                if declared is not None and not classes:
                    name, pstart, pend, bstart, bend = declared

                    if name in self.functions_by_name:
                        ambiguous.add(name)
                    else:
                        self.functions_by_name[name] = (bstart, bend, self.parameters(pstart, pend))

        for name in ambiguous:
            del self.functions_by_name[name]

    def is_(self, index: int, *values: str) -> bool:
        return 0 <= index < len(self.code) and self.code[index].kind == 'op' and self.code[index].value in values

    def word(self, index: int) -> str:
        return self.code[index].value.lower() if 0 <= index < len(self.code) and self.code[index].kind == 'name' else ''

    def declare(self, index: int) -> Optional[Tuple[str, int, int, int, int]]:
        """
        Set a function's body apart: it is followed on its own. Returns
        its name, the bounds of its parameter list and the bounds of
        its body, for a plain (non-method) function of that name, so a
        call to it elsewhere in the file can be resolved and followed.
        """

        at = index + 1
        name = ''

        while at < len(self.code) and not self.is_(at, '(', ';'):
            name = self.code[at].value if self.code[at].kind == 'name' else name
            at += 1

        opened = at if self.is_(at, '(') else -1
        at = self.ends.get(at, len(self.code))

        while at < len(self.code) and not self.is_(at, '{', ';'):
            at = self.ends[at] if self.is_(at, '(') else at + 1

        if self.is_(at, '{'):
            self.inner.append((f'{name}()' if name else 'a closure', at + 1, self.ends[at]))
            self.bodies[index] = self.ends[at]

            if name and opened >= 0:
                return name.lower(), opened + 1, self.ends[opened], at + 1, self.ends[at]

        return None

    def parameters(self, start: int, end: int) -> List[Optional[str]]:
        """
        A function's own parameter names, in order; `None` for one a
        call cannot be matched to positionally (collected by `...`).
        """

        names: List[Optional[str]] = []

        for begin, stop in self.split(start, end, ','):
            if self.has(begin, stop, {'...'}) >= 0:
                names.append(None)
                continue

            names.append(next((self.code[at].value for at in range(begin, stop) if self.code[at].kind == 'var'), None))

        return names

    def run(self) -> List[Dict[str, Any]]:
        self.function = 'the page'
        self.walk(0, len(self.code), {})

        for name, start, end in self.inner:
            self.function = name
            self.walk(start, end, {})

        return sorted(self.found.values(), key=lambda item: item['line'])

    def skip(self, index: int) -> int:
        """
        The index after this token, or after all its brackets hold.
        """

        return self.bodies.get(index, self.ends.get(index, index)) + 1

    def split(self, start: int, end: int, *values: str) -> List[Tuple[int, int]]:
        """
        The parts between separators, outside any brackets.
        """

        out: List[Tuple[int, int]] = []
        at = begin = start

        while at < end:
            token = self.code[at]

            if (token.kind == 'op' and token.value in values) or (token.kind == 'name' and token.value.lower() in values):
                out.append((begin, at))
                begin = at + 1

            at = self.skip(at)

        return [*out, (begin, end)]

    def has(self, start: int, end: int, values: set) -> int:
        """
        The first of these signs outside brackets, or -1.
        """

        at = start

        while at < end:
            token = self.code[at]

            if (token.kind == 'op' and token.value in values) or (token.kind == 'name' and token.value.lower() in values):
                return at

            at = self.skip(at)

        return -1

    def chain(self, start: int, end: int) -> int:
        """
        Where a variable with its keys and properties ends.
        """

        at = start + 1

        while at < end:
            if self.is_(at, '['):
                at = self.ends[at] + 1
            elif self.is_(at, '->', '?->', '::') and at + 1 < end and self.code[at + 1].kind in ('name', 'var') and not self.is_(at + 2, '('):
                at += 2
            else:
                break

        return at

    def key(self, start: int, end: int) -> str:
        return ''.join(token.value for token in self.code[start:end])

    def lead(self, start: int, end: int) -> str:
        """
        The written-out text a value begins with.
        """

        text = ''

        for begin, stop in self.split(start, end, '.'):
            if stop - begin == 1 and self.code[begin].kind == 'str':
                text += self.code[begin].value
            elif self.is_(begin, '(') and self.ends[begin] == stop - 1:
                inner = self.lead(begin + 1, stop - 1)
                whole = all(token.kind == 'str' or token.value in '(.)' for token in self.code[begin:stop])
                text += inner

                if not whole:
                    break
            else:
                break

        return text

    def read(self, start: int, end: int, env: Env) -> Pieces:
        """
        Request data in a variable, from what it was given or because it
        is a request variable itself.
        """

        name = self.code[start].value
        full = self.key(start, end)

        if f'!{full}' in env or f'!{name}' in env:
            return NONE

        line = self.code[start].line

        if name in SOURCES:
            return frozenset({Piece(line, SOURCES[name])})

        if name == '$_SERVER' and end > start + 2 and self.code[start + 2].kind == 'str':
            key = self.code[start + 2].value

            if key in SERVER:
                return frozenset({Piece(line, SERVER[key])})

            return frozenset({Piece(line, BROWSER_ONLY)}) if key.startswith('HTTP_') and key != 'HTTP_HOST' else NONE

        if name == '$_FILES' and any(token.kind == 'str' and token.value == 'name' for token in self.code[start:end]):
            return frozenset({Piece(line, BROWSER_ONLY)})

        for stop in range(end, start, -1):
            if (known := env.get(self.key(start, stop))) is not None:
                return known

        return NONE

    def value(self, start: int, end: int, env: Env) -> Pieces:
        """
        Request data an expression can hold.
        """

        while start < end and self.is_(start, '@', '&'):
            start += 1

        if start >= end:
            return NONE

        if (sign := self.has(start, end, ASSIGNS)) > 0:
            return self.value(sign + 1, end, env)

        if (sign := self.has(start, end, {'?'})) > 0:
            other = self.has(sign + 1, end, {':'})

            if other < 0:
                return NONE

            yes, no = dict(env), dict(env)
            self.guard(start, sign, yes, True)
            self.guard(start, sign, no, False)
            first = self.value(sign + 1, other, yes) if other > sign + 1 else self.value(start, sign, env)

            return first | self.value(other + 1, end, no)

        if self.has(start, end, {'??'}) > 0:
            return frozenset().union(*(self.value(*part, env) for part in self.split(start, end, '??')))

        if self.has(start, end, COMPARES) >= 0:
            return NONE

        parts = self.split(start, end, '.')

        if len(parts) > 1:
            pieces = frozenset().union(*(self.value(*part, env) for part in parts))

            return placed(re.sub(r'(?i)^\s*location:\s*', '', self.lead(start, end)), pieces) if pieces else NONE

        if self.has(start, end, SUMS) >= 0:
            return NONE

        return self.primary(start, end, env)

    def primary(self, start: int, end: int, env: Env) -> Pieces:
        token = self.code[start]

        if token.kind == 'cast':
            return self.value(start + 1, end, env) if token.value in ('string', 'array', 'object', 'binary') else NONE

        if token.kind == 'var':
            stop = self.chain(start, end)

            if stop < end and self.is_(stop, '->', '?->', '::') and self.is_(stop + 2, '('):
                return self.returned(self.word(stop + 1), stop + 2, env)

            return self.read(start, stop, env)

        if self.is_(start, '(', '['):
            close = self.ends[start]

            if self.is_(start, '('):
                return self.value(start + 1, close, env)

            return self.items(start + 1, close, env)

        if token.kind == 'name' and self.is_(start + 1, '('):
            return self.returned(token.value.lower(), start + 1, env)

        return NONE

    def items(self, start: int, end: int, env: Env) -> Pieces:
        out: Pieces = NONE

        for begin, stop in self.split(start, end, ','):
            arrow = self.has(begin, stop, {'=>'})
            out |= self.value(arrow + 1 if arrow >= 0 else begin, stop, env)

        return out

    def returned(self, name: str, opened: int, env: Env) -> Pieces:
        """
        Request data a call hands back.
        """

        start, end = opened + 1, self.ends[opened]

        if name in ESCAPES:
            return frozenset(Piece(item.line, item.safe | ESCAPES[name]) for item in self.items(start, end, env))

        if name in KEEPS:
            return self.items(start, end, env)

        arguments = self.split(start, end, ',')

        if name == 'filter_input' and len(arguments) == 2 and self.word(start) in ('input_get', 'input_post', 'input_cookie'):
            return frozenset({Piece(self.code[opened].line, BROWSER_ONLY if self.word(start) == 'input_cookie' else NOWHERE)})

        if name == 'file_get_contents' and self.code[start].kind == 'str' and self.code[start].value == 'php://input':
            return frozenset({Piece(self.code[opened].line, BROWSER_ONLY)})

        return NONE

    def variables(self, start: int, end: int) -> List[str]:
        """
        The variables an expression names, each with its keys.
        """

        out = []
        at = start

        while at < end:
            if self.code[at].kind == 'var':
                stop = self.chain(at, end)
                out.append(self.key(at, stop))
                at = stop
            else:
                at += 1

        return out

    def weak_guard(self, start: int, end: int) -> bool:
        """
        A guard call that does not actually clear the value: a `preg_match`
        whose pattern is not anchored at the end, or a `filter_var` that
        sanitises rather than validates (no `FILTER_VALIDATE_*`) or only
        confirms the shape of a URL or address (`FILTER_VALIDATE_URL` and
        the like), which leaves a string the attacker still steers.
        """

        name = self.word(start)

        if name == 'preg_match':
            pattern = next((token.value for token in self.code[start:end] if token.kind == 'str'), None)

            return pattern is None or not php_anchored(pattern)

        if name == 'filter_var':
            validators = [token.value.lower() for token in self.code[start:end] if token.kind == 'name' and token.value.lower().startswith('filter_validate')]

            return not validators or all(validator in SHAPE_FILTERS for validator in validators)

        return False

    def truthy(self, start: int, end: int) -> Optional[bool]:
        """
        Whether one token stands for a truthy (`true`, `1`) or a falsy
        (`false`, `null`, `0`) literal, or `None` when it is neither.
        """

        if end - start != 1:
            return None

        token = self.code[start]

        if token.kind == 'name' and token.value.lower() in ('true', 'false', 'null'):
            return token.value.lower() == 'true'

        if token.kind == 'num':
            return token.value not in ('0', '0.0', '')

        return None

    def guard(self, start: int, end: int, env: Env, holds: bool) -> None:
        """
        Drop the values a test proves harmless when it is `holds`.
        """

        while start < end and self.is_(start, '(') and self.ends[start] == end - 1:
            start, end = start + 1, end - 1

        if start >= end:
            return

        for signs, when in (({'||', 'or'}, False), ({'&&', 'and'}, True)):
            if self.has(start, end, signs) > 0:
                if holds is when:
                    for part in self.split(start, end, *signs):
                        self.guard(*part, env, holds)

                return

        if self.is_(start, '!'):
            self.guard(start + 1, end, env, not holds)

            return

        spot = self.has(start, end, EQUALITIES)
        checked: List[str] = []

        if spot > 0:
            sides = ((start, spot), (spot + 1, end))
            equal = self.code[spot].value in ('==', '===')
            guarded = next((side for side in sides if self.word(side[0]) in GUARDS and self.is_(side[0] + 1, '(')), None)

            if guarded is not None:
                truthy = self.truthy(*(sides[1] if guarded is sides[0] else sides[0]))

                if truthy is not None and (equal ^ truthy ^ holds) and not self.weak_guard(*guarded):
                    checked = self.variables(*guarded)
            elif equal is holds and any(all(token.kind in ('str', 'num') for token in self.code[begin:stop]) and stop > begin for begin, stop in sides) and not (self.is_(start + 1, '(') and self.word(start)):
                checked = [name for side in sides for name in self.variables(*side)]
        elif holds and self.word(start) in GUARDS and self.has(start, end, COMPARES) < 0 and not self.weak_guard(start, end):
            checked = self.variables(start, end)

        for name in checked:
            env.pop(name, None)
            env[f'!{name}'] = NONE

    def report(self, kind: Kind, pieces: Pieces, line: int, call: str) -> None:
        if kind is XSS and self.data:
            return

        reached = [item.line for item in pieces if kind not in item.safe]

        if reached:
            self.found.setdefault((line, kind), {'kind': kind, 'line': line, 'source': min(reached), 'call': call, 'function': self.function})

    def entities(self, arguments: List[Tuple[int, int]]) -> bool:
        """
        Whether a `libxml` option that turns on entity or DTD processing is
        named in the arguments, so the parser will read entities.
        """

        return any(self.code[at].kind == 'name' and self.code[at].value.lower() in ENTITY_FLAGS for begin, stop in arguments for at in range(begin, stop))

    def called(self, index: int, env: Env) -> None:
        """
        Check one call for request data it must not receive.
        """

        name = self.word(index)
        line = self.code[index].line
        arguments = self.split(index + 2, self.ends[index + 1], ',')
        method = self.is_(index - 1, '->', '?->', '::')

        if method:
            before = self.code[max(0, index - 4):index - 1]

            if name in METHODS and not any(NOT_A_DATABASE.search(token.value) for token in before if token.kind != 'op'):
                self.report(SQL, self.value(*arguments[0], env), line, name)
            elif name == 'createtemplate' and arguments:
                self.report(TEMPLATE, self.value(*arguments[0], env), line, name)
            elif name in ('display', 'fetch') and arguments and re.match(r'\s*(?:string|eval):', self.lead(*arguments[0]), re.I):
                self.report(TEMPLATE, self.value(*arguments[0], env), line, name)
            elif name in ('loadxml', 'loadhtml') and arguments and self.entities(arguments):
                self.report(XXE, self.value(*arguments[0], env), line, name)
            elif name == 'xpath' and arguments:
                self.report(XPATH, self.value(*arguments[0], env), line, name)

            return

        if self.word(index - 1) in ('function', 'new'):
            return

        if name == 'header' and re.match(r'\s*location:', self.lead(*arguments[0]), re.I):
            self.report(REDIRECT, self.value(*arguments[0], env), line, name)
        elif name == 'curl_setopt' and len(arguments) > 2 and self.word(arguments[1][0]) == 'curlopt_url':
            self.report(FETCH, self.value(*arguments[2], env), line, name)
        elif name in ('printf', 'print_r', 'die', 'exit') and not (name == 'print_r' and len(arguments) > 1):
            self.report(XSS, self.items(index + 2, self.ends[index + 1], env), line, name)
        elif name == 'simplexml_load_string' and arguments and self.entities(arguments):
            self.report(XXE, self.value(*arguments[0], env), line, name)
        elif name in CALLS:
            kind, place = CALLS[name]

            if name == 'unserialize' and len(arguments) > 1 or place >= len(arguments):
                return

            self.report(kind, self.value(*arguments[place], env), line, name)
        elif name in self.functions_by_name:
            self.propagate(name, arguments, env)

    def propagate(self, name: str, arguments: List[Tuple[int, int]], env: Env) -> None:
        """
        When this call reaches a plain function the file defines, with
        request data among its arguments, walk that function's body
        with its matching parameters seeded, the same as pyflow does
        for Python.

        Guarded against a cycle (a function already being walked higher
        on this same call chain) and bounded in depth; a finding this
        finds is stamped with the function it is really in, not the
        caller, since `self.function` is set for the walk and restored
        after.
        """

        if self.depth >= MAX_PROPAGATION_DEPTH or name in self.visiting:
            return

        start, end, parameters = self.functions_by_name[name]
        seeded: Env = {}

        for parameter, argument in zip(parameters, arguments):
            if parameter is None:
                continue

            pieces = self.value(*argument, env)

            if pieces:
                seeded[parameter] = pieces

        if not seeded:
            return

        outer, self.function = self.function, f'{name}()'
        self.visiting.add(name)
        self.depth += 1

        try:
            self.walk(start, end, seeded)
        finally:
            self.depth -= 1
            self.visiting.discard(name)
            self.function = outer

    def scan(self, start: int, end: int, env: Env) -> None:
        """
        Follow one expression: check its calls and take in what it assigns.
        """

        if (sign := self.has(start, end, {'?'})) > 0 and (other := self.has(sign + 1, end, {':'})) > 0 and self.has(start, sign, ASSIGNS) < 0:
            yes, no = dict(env), dict(env)
            self.guard(start, sign, yes, True)
            self.guard(start, sign, no, False)
            self.scan(start, sign, env)
            self.scan(sign + 1, other, yes)
            self.scan(other + 1, end, no)

            return

        if self.has(start, end, {'&&', 'and'}) > 0 and self.has(start, end, ASSIGNS | {'||', 'or'}) < 0:
            inner = dict(env)

            for part in self.split(start, end, '&&', 'and'):
                self.scan(*part, inner)
                self.guard(*part, inner, True)

            env.update({name: pieces for name, pieces in inner.items() if name not in env and not name.startswith('!')})

            return

        sign = self.has(start, end, ASSIGNS)

        if sign > 0:
            self.scan(sign + 1, end, env)
            self.assign(start, sign, sign + 1, end, env)

            return

        at = start

        while at < end:
            word = self.word(at)

            if word in WRITES or word in INCLUDES:
                kind = XSS if word in WRITES else INCLUDE

                for part in self.split(at + 1, end, ','):
                    self.report(kind, self.value(*part, env), self.code[at].line, word)
            elif word and self.is_(at + 1, '('):
                self.called(at, env)

            if at in self.bodies:
                at = self.bodies[at] + 1
            elif self.is_(at, '(', '['):
                for part in self.split(at + 1, self.ends[at], ','):
                    self.scan(*part, env)

                at = self.ends[at] + 1
            else:
                at += 1

    def assign(self, start: int, sign: int, begin: int, end: int, env: Env) -> None:
        pieces = self.value(begin, end, env)
        first = next((index for index in range(start, sign) if self.code[index].kind == 'var'), None)

        if first is None:
            return

        if self.is_(start, '[') or self.word(start) == 'list':
            for name in self.variables(start, sign):
                self.bind(name, pieces, env)

            return

        stop = self.chain(first, sign)
        name = self.key(first, stop)
        root = self.code[first].value

        if self.code[sign].value != '=':
            pieces |= env.get(name, NONE)

        self.bind(name, pieces, env)

        if '[' in name and root != '$this' and pieces:
            env[root] = env.get(root, NONE) | pieces

    def bind(self, name: str, pieces: Pieces, env: Env) -> None:
        env.pop(f'!{name}', None)
        env[name] = pieces

    def merge(self, env: Env, branches: List[Env]) -> None:
        """
        After branches: a value holds request data if it does in any, and
        is proved harmless only if it is in all.
        """

        joined: Env = {}

        for branch in branches:
            for name, pieces in branch.items():
                if not name.startswith('!'):
                    joined[name] = joined.get(name, NONE) | pieces
                elif all(name in other for other in branches):
                    joined[name] = NONE

        env.clear()
        env.update(joined)

    def walk(self, start: int, end: int, env: Env) -> str:
        """
        Follow statements in order. Says how they end when nothing after
        them runs: `leave` or `break`.
        """

        at = start

        while at < end:
            at, left = self.step(at, end, env)

            if left:
                return left

        return ''

    def body(self, at: int, end: int, words: Tuple[str, ...]) -> Tuple[int, int, int]:
        """
        A branch or loop body: where it starts and ends, and what follows.
        `if (…): … endif;` counts as well as braces or one statement.
        """

        if self.is_(at, '{'):
            return at + 1, self.ends[at], self.ends[at] + 1

        if self.is_(at, ':'):
            depth, index = 0, at + 1

            while index < end:
                word = self.word(index)

                if depth == 0 and word in words:
                    return at + 1, index, index

                if word in ('if', 'for', 'foreach', 'while', 'switch') and self.is_(index + 1, '(') and self.is_(self.ends[index + 1] + 1, ':'):
                    depth += 1
                elif word in ('endif', 'endfor', 'endforeach', 'endwhile', 'endswitch'):
                    depth -= 1

                index = self.skip(index)

            return at + 1, end, end

        stop = self.after(at, end)

        return at, stop, stop

    def after(self, at: int, end: int) -> int:
        """
        The index after the statement that starts here, without following it.
        """

        word = self.word(at)

        if self.is_(at, '{'):
            return self.ends[at] + 1

        if word in ('if', 'elseif', 'for', 'foreach', 'while', 'switch') and self.is_(at + 1, '('):
            closing = {'if': 'endif', 'elseif': 'endif'}.get(word, f'end{word}')
            at = self.body(self.ends[at + 1] + 1, end, (closing, 'else', 'elseif'))[2]

            while word in ('if', 'elseif') and self.word(at) in ('else', 'elseif'):
                at = self.after(at, end) if self.word(at) == 'elseif' else self.body(at + 1, end, ('endif',))[2]

            return at

        while at < end and not self.is_(at, ';'):
            at = self.skip(at)

        return min(at + 1, end)

    def step(self, at: int, end: int, env: Env) -> Tuple[int, str]:
        word = self.word(at)

        if at in self.bodies:
            return self.bodies[at] + 1, ''

        if self.is_(at, '{'):
            return self.ends[at] + 1, self.walk(at + 1, self.ends[at], env)

        if word == 'if' and self.is_(at + 1, '('):
            return self.branch(at, end, env)

        if word in ('while', 'for', 'foreach', 'switch') and self.is_(at + 1, '('):
            return self.loop(word, at, end, env), ''

        if word in ('class', 'interface', 'trait', 'enum', 'namespace', 'try', 'finally', 'do', 'else'):
            while at < end and not self.is_(at, '{', ';'):
                at += 1

            if not self.is_(at, '{') or word in ('class', 'interface', 'trait', 'enum'):
                return self.skip(at) if at < end else end, ''

            left = self.walk(at + 1, self.ends[at], env)

            return self.ends[at] + 1, '' if word in ('try', 'do') else left

        if word == 'catch' and self.is_(at + 1, '('):
            opened = self.ends[at + 1] + 1
            inner = dict(env)

            if not self.walk(opened + 1, self.ends[opened], inner):
                self.merge(env, [dict(env), inner])

            return self.ends[opened] + 1, ''

        stop = at

        while stop < end and not self.is_(stop, ';'):
            stop = self.skip(stop)

        stop = min(stop, end)
        self.scan(at + 1 if word in ('return', 'throw') else at, stop, env)

        return stop + 1, 'leave' if word in LEAVES else 'break' if word in ('break', 'continue') else ''

    def branch(self, at: int, end: int, env: Env) -> Tuple[int, str]:
        """
        An `if` with everything that hangs on it.
        """

        going: List[Env] = []
        lefts: List[str] = []
        rest = env

        while True:
            opened = at + 1
            close = self.ends[opened]
            self.scan(opened + 1, close, rest)
            inner, rest = dict(rest), dict(rest)
            self.guard(opened + 1, close, inner, True)
            self.guard(opened + 1, close, rest, False)
            begin, stop, at = self.body(close + 1, end, ('else', 'elseif', 'endif'))
            lefts.append(self.walk(begin, stop, inner))

            if not lefts[-1]:
                going.append(inner)

            if self.word(at) == 'elseif' and self.is_(at + 1, '('):
                continue

            if self.word(at) == 'else' and self.word(at + 1) == 'if' and self.is_(at + 2, '('):
                at += 1
                continue

            break

        if self.word(at) == 'else':
            begin, stop, at = self.body(at + 1, end, ('endif',))
            lefts.append(self.walk(begin, stop, rest))
        else:
            lefts.append('')

        if not lefts[-1]:
            going.append(rest)

        if self.word(at) == 'endif':
            at += 1

        self.merge(env, going or [rest])

        return at, '' if going else 'break' if 'break' in lefts else 'leave'

    def loop(self, word: str, at: int, end: int, env: Env) -> int:
        """
        A loop or a `switch`, whose cases are fixed values of its subject.
        """

        opened, close = at + 1, self.ends[at + 1]
        inner = dict(env)

        if word == 'foreach' and (sign := self.has(opened + 1, close, {'as'})) > 0:
            self.scan(opened + 1, sign, env)
            pieces = self.value(opened + 1, sign, env)

            for name in self.variables(sign + 1, close):
                self.bind(name, pieces, inner)
        else:
            for part in self.split(opened + 1, close, ';'):
                self.scan(*part, inner)

            if word == 'while':
                self.guard(opened + 1, close, inner, True)

        begin, stop, at = self.body(close + 1, end, (f'end{word}',))

        if word == 'switch':
            for name in self.variables(opened + 1, close):
                inner.pop(name, None)
                inner[f'!{name}'] = NONE

            cases = [index for index in range(begin, stop) if self.word(index) in ('case', 'default') and self.is_(index + (1 if self.word(index) == 'default' else 2), ':', ';')]
            ends = [dict(env)]

            for index, start in enumerate(cases):
                branch = dict(inner)

                if self.walk(start + (2 if self.word(start) == 'default' else 3), cases[index + 1] if index + 1 < len(cases) else stop, branch) != 'leave':
                    ends.append({name: pieces for name, pieces in branch.items() if name in env or not name.startswith('!')})

            self.merge(env, ends)
        else:
            self.walk(begin, stop, inner)
            self.merge(env, [dict(env), inner])

        return at + 1 if self.word(at) == f'end{word}' else at


def php_flows(text: str) -> List[Dict[str, Any]]:
    """
    Request data that reaches a dangerous call, in line order.

    Raises:
        ValueError: The text is not PHP this can read.
    """

    try:
        return Page(text).run()
    except (ValueError, RecursionError, IndexError, KeyError) as error:
        raise ValueError('not readable PHP') from error
