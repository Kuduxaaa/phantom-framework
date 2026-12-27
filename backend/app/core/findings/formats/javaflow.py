"""
Data flow in Java source (`docs/guides/findings.md`, "Source code"): a
value a servlet or a controller reads from the request, followed inside
each method to a call that must not receive it as is. The code is read as
text, never compiled or run.

Request data is a parameter annotated for binding (`@RequestParam`,
`@PathVariable`, `@RequestBody`, `@RequestHeader`, `@CookieValue`), or what
a request object yields (`request.getParameter`, `getHeader`,
`getQueryString`, `getReader`). It is followed to a database query
(`Statement.executeQuery`, `createQuery`, a `JdbcTemplate` call), a shell
command (`Runtime.exec`, `new ProcessBuilder`), a file path (`new File`,
`Paths.get`), a redirect (`sendRedirect`), the response writer, a script
engine (`eval`), an expression language (SpEL or OGNL `parseExpression`,
an OGNL or MVEL call), a template engine (a Velocity `evaluate`), an
outgoing request (`new URL`, a `RestTemplate` call) or an unsafe
deserialiser (`new ObjectInputStream`, `new XMLDecoder`, `XStream.fromXML`,
a SnakeYAML `load`).

As with Python (`pyflow.py`), PHP (`phpflow.py`) and JavaScript
(`jsflow.py`), only what can be followed is reported. A value turned into a
number, checked against a pattern, or passed through an escape
(`HtmlUtils.htmlEscape`, `Encode.forHtml`, `Integer.parseInt`) for the use
it reaches is dropped, so a weakness across methods is missed rather than
guessed.
"""

import re

from typing import Any, Dict, FrozenSet, List, NamedTuple, Optional, Set, Tuple

from app.core.findings.formats.phpflow import XSS
from app.core.findings.formats.pyflow import CODE, COMMAND, FETCH, READ, REDIRECT, SQL, TEMPLATE, UNPACK, Kind


EL = Kind('Expression language injection in source code', 'CWE-917', 'high', 'Do not evaluate request data as an expression; pass it as a parameter to a fixed expression, or use a parser that cannot reach application objects.')

XXE = Kind('XML external entity injection in source code', 'CWE-611', 'high', 'Harden the parser before it reads untrusted XML: set `XMLConstants.FEATURE_SECURE_PROCESSING`, and disable DOCTYPE declarations and external entities on the factory.')

XXE_CALLS = {'parse', 'read', 'build', 'unmarshal'}
"""
Methods that read XML into a tree. Java's parsers resolve entities and
load DTDs unless hardened, so request data reaching one is an
external-entity injection. The names are common, so a call is flagged
only on a parser: a receiver that names one, or a variable declared or
built as one.
"""

XXE_OWNERS = re.compile(r'documentbuilder|saxparser|saxreader|saxbuilder|xmlreader|xmlinputfactory|unmarshaller|digester|xmlstreamreader', re.I)
"""
A receiver or type that names an XML parser known to resolve entities.
"""

EL_CALLS = {'parseexpression'}
"""
SpEL and OGNL read request text into an expression that reaches
application objects and, through them, arbitrary code.
"""

EL_OWNED = {'getvalue', 'setvalue', 'eval', 'executeexpression', 'evaltoboolean', 'compileexpression'}
"""
OGNL and MVEL entry points that run an expression; flagged only on a
receiver that names the library, as the words are common elsewhere.
"""

EL_OWNERS = re.compile(r'ognl|mvel', re.I)
"""
A receiver that names an expression-language engine.
"""

REQUEST_ANNOTATIONS = {'requestparam', 'pathvariable', 'requestbody', 'requestheader', 'cookievalue', 'modelattribute', 'requestpart', 'matrixvariable'}
"""
Spring annotations that bind a method parameter to the request.
"""

REQUEST_HINT = re.compile(r'request|req|httpservletrequest|servletrequest', re.I)
"""
A receiver whose getters read the request.
"""

DISTINCT_GETTERS = {'getparameter', 'getparametervalues', 'getparametermap', 'getquerystring'}
"""
Request getters named on no other common object, tainting without a hint.
"""

REQUEST_GETTERS = DISTINCT_GETTERS | {'getheader', 'getheaders', 'getheadernames', 'getrequesturi', 'getrequesturl', 'getpathinfo', 'getpathtranslated', 'getreader', 'getinputstream', 'getpart', 'getparts', 'getcookies', 'getremoteuser', 'getauthtype'}
"""
Methods of a request object whose result an attacker controls.
"""

HTML_BREAKS = {'htmlescape', 'escapehtml', 'escapehtml4', 'escapehtml3', 'forhtml', 'forhtmlcontent', 'forhtmlattribute', 'encodeforhtml', 'encodeforhtmlattribute', 'escapexml', 'escapexml10', 'escapexml11', 'stripxss', 'cleanxss', 'polish'}
"""
Calls that make a value safe to put on a page.
"""

URL_BREAKS = {'encode', 'urlencode', 'forurlparameter', 'encodeforurl'}
"""
Calls that make a value safe inside a URL query (not to start one).
"""

VALUE_BREAKS = {'parseint', 'parselong', 'parsedouble', 'parsefloat', 'parseboolean', 'parseshort', 'parsebyte', 'valueof', 'fromstring', 'hashcode', 'length', 'size', 'isempty', 'isblank', 'equals', 'equalsignorecase', 'matches', 'compareto', 'comparetoignorecase', 'indexof', 'lastindexof', 'contains', 'startswith', 'endswith'}
"""
Calls that yield a number, a boolean or an id, not attacker text.
"""

KEEPS = {'trim', 'strip', 'stripleading', 'striptrailing', 'tolowercase', 'touppercase', 'substring', 'subsequence', 'replace', 'replaceall', 'replacefirst', 'concat', 'split', 'join', 'tostring', 'intern', 'repeat', 'format', 'formatted', 'stripindent', 'translateescapes', 'get', 'getvalue', 'getfirst', 'nexttoken', 'readline', 'decode', 'getordefault'}
"""
Calls that keep a value tainted (they shape text without making it safe).
"""

SQL_CALLS = {'executequery', 'executeupdate', 'executelargeupdate', 'preparestatement', 'preparecall', 'createquery', 'createnativequery', 'createsqlquery', 'addbatch'}
"""
Methods that run SQL text; the text must never be built from input.
"""

SQL_MAYBE = {'execute', 'query', 'queryforobject', 'queryforlist', 'queryformap', 'queryforrowset', 'queryforstream', 'update', 'batchupdate'}
"""
Methods that run SQL only on a database-like receiver.
"""

DB_HINT = re.compile(r'jdbc|template|statement|connection|conn|session|entitymanager|\bem\b|\bst\b|\bstmt\b|datasource|db|sql|dsl|dao|repository', re.I)

INCIDENTAL_DB = re.compile(r'feedback|disconnect|carpool|poolside', re.I)

FILE_CLASSES = {'file', 'fileinputstream', 'fileoutputstream', 'filereader', 'filewriter', 'randomaccessfile'}

FETCH_CLASSES = {'url', 'uri'}

UNPACK_CLASSES = {'objectinputstream', 'xmldecoder'}

CARRIER_CLASSES = {'stringreader', 'chararrayreader', 'stringbufferinputstream', 'bufferedreader', 'inputstreamreader', 'linenumberreader', 'pushbackreader', 'bytearrayinputstream'}
"""
Readers and streams that only wrap their argument, so request data put
into one is still request data where the wrapper is used.
"""

FETCH_CALLS = {'getforobject', 'getforentity', 'postforobject', 'postforentity', 'exchange', 'execute', 'openconnection', 'openstream'}

MAX_FINDINGS = 400

MAX_DEPTH = 400


class Token(NamedTuple):
    kind:  str
    value: str
    line:  int


Env = Dict[str, int]

Method = Tuple[int, int, str, int, int]


TOKENIZER = re.compile(r'''
    (?P<space>\s+)
  | (?P<line_comment>//[^\n]*)
  | (?P<block_comment>/\*.*?\*/)
  | (?P<textblock>"""(?:\\.|[^\\]|"(?!""))*?""")
  | (?P<string>"(?:\\.|[^"\\\n])*")
  | (?P<char>'(?:\\.|[^'\\\n])')
  | (?P<number>\.?\d[\w.]*)
  | (?P<name>[A-Za-z_$][\w$]*)
  | (?P<punct>>>>=|>>>|<<=|>>=|->|::|\+\+|--|<<|>>|<=|>=|==|!=|&&|\|\||[-+*/%&|^]=|[-+*/%=<>!~?:;,.()\[\]{}&|^@])
''', re.X | re.S)


def tokenize(text: str) -> List[Token]:
    """
    The tokens of a Java file, comments dropped, a text block kept as one
    string and a character literal as a number (never attacker text).

    Raises:
        ValueError: Something in it is not Java.
    """

    out: List[Token] = []
    at = 0
    line = 1

    while at < len(text):
        match = TOKENIZER.match(text, at)

        if match is None:
            raise ValueError('not readable Java')

        kind = match.lastgroup
        value = match.group(0)
        at = match.end()

        if kind in ('space', 'line_comment', 'block_comment'):
            line += value.count('\n')
            continue

        if kind == 'textblock':
            out.append(Token('string', value[3:-3], line))
        elif kind == 'string':
            out.append(Token('string', value[1:-1], line))
        elif kind == 'char':
            out.append(Token('number', value, line))
        else:
            out.append(Token(kind, value, line))

        line += value.count('\n')

    return out


class Source:
    """
    One file: its tokens, and the weak uses of request data found in them.
    """

    def __init__(self, text: str):
        self.code = tokenize(text)
        self.ends = self.pairs()
        self.found: Dict[Tuple[int, int], Dict[str, Any]] = {}
        self.function = 'the file'
        self.parsers: Set[str] = set()
        # A StringBuilder/StringBuffer is an in-memory buffer, never the HTTP
        # response, so its `.append` must not be read as a reflected-XSS sink.
        self.buffers = {name.lower() for name in re.findall(r'\bStringBu(?:ilder|ffer)\s+(\w+)', text)} | {name.lower() for name in re.findall(r'\b(\w+)\s*=\s*new\s+StringBu(?:ilder|ffer)\b', text)}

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
                    raise ValueError('not readable Java')

                found[waiting.pop()] = index

        if waiting:
            raise ValueError('not readable Java')

        return found

    def run(self) -> List[Dict[str, Any]]:
        for start, end, name, head, tail in self.methods():
            self.function = name
            self.parsers = set()
            self.walk(start, end, self.parameters(head, tail))

        return sorted(self.found.values(), key=lambda item: item['line'])

    def is_(self, index: int, *values: str) -> bool:
        return 0 <= index < len(self.code) and self.code[index].kind == 'punct' and self.code[index].value in values

    def word(self, index: int) -> str:
        return self.code[index].value if 0 <= index < len(self.code) and self.code[index].kind == 'name' else ''

    def methods(self) -> List[Method]:
        """
        Each method body: where it starts and ends, a name for it, and the
        span of its parameter list. A declaration is a name and a type
        before `(...)`, with a `{` body after an optional `throws` clause.
        """

        found: List[Method] = []
        control = {'if', 'for', 'while', 'switch', 'catch', 'synchronized', 'return', 'new', 'else', 'do', 'try'}

        for opened, close in sorted(self.ends.items()):
            if not self.is_(opened, '('):
                continue

            name = self.word(opened - 1)

            if not name or name in control or not (self.word(opened - 2) or self.is_(opened - 2, '>', ']')):
                continue

            body = close + 1

            if self.word(body) == 'throws':
                while body < len(self.code) and not self.is_(body, '{', ';'):
                    body += 1

            if self.is_(body, '{'):
                found.append((body + 1, self.ends[body], f'{name}()', opened, close))

        return found

    def parameters(self, opened: int, close: int) -> Env:
        """
        A method parameter bound to the request (`@RequestParam String q`)
        taints its name at the line it is declared on.
        """

        env: Env = {}

        for start, end in self.commas(opened + 1, close):
            annotated = any(self.is_(at, '@') and self.word(at + 1).lower() in REQUEST_ANNOTATIONS for at in range(start, end))

            if not annotated:
                continue

            names = [at for at in range(start, end) if self.code[at].kind == 'name' and not self.is_(at - 1, '@', '.')]

            if names:
                last = names[-1]
                env[self.code[last].value] = self.code[last].line

        return env

    def chain(self, start: int, end: int) -> int:
        """
        Where a value with its members, calls, indexes and a leading `new`
        and its constructor call ends.
        """

        at = start + 1

        if self.word(start) == 'new' and at < end and self.code[at].kind == 'name':
            at += 1

            while self.is_(at, '.') and self.word(at + 1):
                at += 2

        while at < end:
            if self.is_(at, '.') and self.word(at + 1):
                at += 2
            elif self.is_(at, '(', '[') and at in self.ends:
                at = self.ends[at] + 1
            else:
                break

        return at

    def dotted(self, start: int, stop: int) -> str:
        parts: List[str] = []
        at = start

        while at < stop:
            if self.code[at].kind == 'name':
                parts.append(self.code[at].value.lower())
                at += 1
            elif self.is_(at, '.'):
                at += 1
            elif self.is_(at, '(', '[') and at in self.ends:
                at = self.ends[at] + 1
            else:
                break

        return '.'.join(parts)

    def taint(self, start: int, end: int, env: Env) -> Optional[int]:
        """
        The line the request data in this value came from, if any.
        """

        while start < end and self.is_(start, '(') and self.ends.get(start) == end - 1:
            start, end = start + 1, end - 1

        while start < end and (self.is_(start, '!', '+', '-', '~') or self.is_cast(start, end)):
            start = self.ends[start] + 1 if self.is_(start, '(') else start + 1

        if start >= end:
            return None

        if (ternary := self.top(start, end, {'?'})) > 0:
            colon = self.top(ternary + 1, end, {':'})

            if colon > 0:
                return self.taint(ternary + 1, colon, env) or self.taint(colon + 1, end, env)

        if self.top(start, end, {'+'}) > 0:
            return self.any_part(start, end, {'+'}, env)

        if self.top(start, end, {'==', '!=', '<', '>', '<=', '>=', '&&', '||', 'instanceof'}) > 0:
            return None

        token = self.code[start]

        if token.kind in ('string', 'number'):
            return None

        if token.kind == 'name':
            return self.chain_taint(start, end, env)

        if self.is_(start, '(', '[') and start in self.ends:
            return self.any(start + 1, self.ends[start], env)

        return None

    def is_cast(self, start: int, end: int) -> bool:
        """
        A cast `(Type) value`: a parenthesised type name, nothing else.
        """

        return self.is_(start, '(') and self.ends.get(start, -1) < end - 1 and self.word(start + 1) != '' and self.chain(start + 1, self.ends[start]) == self.ends[start]

    def chain_taint(self, start: int, end: int, env: Env) -> Optional[int]:
        """
        Request data in a value with its members and calls. A bound
        parameter or a request getter taints it; a call that keeps text
        (`trim`, `substring`) keeps it; a sanitiser, a conversion or an
        unknown call drops it.
        """

        line: Optional[int] = None
        at = start
        new = self.word(at) == 'new'

        if new:
            at += 1

            while self.is_(at, '.') and self.word(at + 1):
                at += 2

        if at >= end or self.code[at].kind != 'name':
            return None

        base = self.code[at].value
        path = base.lower()
        at += 1

        if not new and base in env:
            line = env[base]

        if new and self.is_(at, '(') and at in self.ends:
            close = self.ends[at]

            if path in FETCH_CLASSES or path in CARRIER_CLASSES:
                line = line if line is not None else self.any(at + 1, close, env)

            at = close + 1

        while at < end:
            if self.is_(at, '.') and self.word(at + 1):
                member = self.code[at + 1].value.lower()
                at += 2

                if self.is_(at, '(') and at in self.ends:
                    close = self.ends[at]
                    line = self.after_call(member, path, line, at, close, env)
                    at = close + 1
                else:
                    path = f'{path}.{member}'
            elif self.is_(at, '(') and at in self.ends:
                close = self.ends[at]

                if path in HTML_BREAKS or path in URL_BREAKS or path in VALUE_BREAKS:
                    line = None
                elif path in KEEPS:
                    line = line if line is not None else self.any(at + 1, close, env)
                elif not new:
                    line = None

                at = close + 1
            elif self.is_(at, '[') and at in self.ends:
                at = self.ends[at] + 1
            else:
                break

        return line

    def after_call(self, member: str, path: str, line: Optional[int], opened: int, close: int, env: Env) -> Optional[int]:
        """
        How a call in a chain changes taint: a request getter brings it in, a
        keeper carries it, a sanitiser or a plain value drops it.
        """

        if member == 'valueof' and (path == 'string' or path.endswith('.string')):
            return line if line is not None else self.any(opened + 1, close, env)

        if member in HTML_BREAKS or member in URL_BREAKS or member in VALUE_BREAKS:
            return None

        if member in DISTINCT_GETTERS or (member in REQUEST_GETTERS and REQUEST_HINT.search(path)):
            return line if line is not None else self.code[opened].line

        if member in KEEPS:
            return line if line is not None else self.any(opened + 1, close, env)

        return None

    def sanitised(self, start: int, stop: int, context: str) -> bool:
        # String.valueOf returns the text unchanged, so it must not read here
        # as a converter the way Integer.valueOf and the parse* calls do.
        dotted = re.sub(r'\bstring\.valueof\b', '', self.dotted(start, stop))
        names = re.findall(r'[a-z_$][\w$]*', dotted)
        breaks = HTML_BREAKS if context == 'html' else URL_BREAKS

        return any(name in breaks or name in VALUE_BREAKS for name in names)

    def any(self, start: int, end: int, env: Env) -> Optional[int]:
        return next((line for a, b in self.commas(start, end) if (line := self.taint(a, b, env)) is not None), None)

    def any_part(self, start: int, end: int, signs: FrozenSet[str], env: Env) -> Optional[int]:
        return next((line for a, b in self.split(start, end, signs) if (line := self.taint(a, b, env)) is not None), None)

    def commas(self, start: int, end: int) -> List[Tuple[int, int]]:
        return self.split(start, end, {','})

    def split(self, start: int, end: int, signs: FrozenSet[str]) -> List[Tuple[int, int]]:
        out: List[Tuple[int, int]] = []
        begin = start
        at = start

        while at < end:
            if self.is_(at, '(', '[', '{') and at in self.ends:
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
            if self.is_(at, '(', '[', '{') and at in self.ends:
                at = self.ends[at] + 1
                continue

            token = self.code[at]

            if token.value in signs and (token.kind == 'punct' or token.kind == 'name'):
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
            if self.is_(at, '{') and at in self.ends:
                self.walk(at + 1, self.ends[at], env)
                at = self.ends[at] + 1
                continue

            if self.is_(at, '(', '[') and at in self.ends:
                self.scan(at + 1, self.ends[at], env)
                at = self.ends[at] + 1
                continue

            at += 1

        self.scan(start, end, env)
        self.assignment(start, end, env)

    def scan(self, start: int, end: int, env: Env) -> None:
        at = start

        while at < end:
            if self.is_(at, '{') and at in self.ends:
                at = self.ends[at] + 1
                continue

            if self.code[at].kind == 'name':
                stop = self.chain(at, end)
                place = at

                while place < stop:
                    opened = self.call_open(place, stop)

                    if opened < 0 or opened >= stop:
                        break

                    self.check_call(at, opened, env)
                    place = self.ends[opened] + 1
                    place = place + 1 if self.is_(place, '.') else place

                at = max(stop, at + 1)
                continue

            at += 1

    def check_call(self, start: int, opened: int, env: Env) -> None:
        """
        One call, at the `(` `opened`, with `start` the root of its chain:
        report it when it receives request data it must not.
        """

        if self.ends.get(opened, -1) <= opened:
            return

        close = self.ends[opened]
        name = self.word(opened - 1).lower()
        path = self.dotted(start, opened)
        members = path.rsplit('.', 2)
        owner = members[-2] if len(members) > 1 else (members[0] if members else '')
        new = self.word(start) == 'new'
        klass = self.word(start + 1).lower() if new else ''
        kind: Optional[Kind] = None
        index = 0
        context = 'code'

        any_arg = False
        every = False

        if name in SQL_CALLS:
            kind, index, context = SQL, 0, 'sql'
        elif name in SQL_MAYBE and DB_HINT.search(owner) and DB_HINT.search(INCIDENTAL_DB.sub('', owner)):
            kind, index, context = SQL, 0, 'sql'
        elif name == 'exec' and ('runtime' in path or 'getruntime' in path):
            kind, context, any_arg = COMMAND, 'shell', True
        elif new and klass == 'processbuilder':
            kind, context, any_arg = COMMAND, 'shell', True
        elif name == 'command' and 'processbuilder' in owner:
            kind, context, any_arg = COMMAND, 'shell', True
        elif new and klass in FILE_CLASSES:
            kind, context, any_arg = READ, 'path', True
        elif name == 'get' and owner in ('paths',):
            kind, context, any_arg = READ, 'path', True
        elif name == 'sendredirect':
            kind, index, context = REDIRECT, 0, 'url'
        elif name in ('write', 'print', 'println', 'format', 'printf') and self.to_response(start, opened):
            kind, context, every = XSS, 'html', True
        elif name == 'append' and self.to_response(start, opened) and self.dotted(start, opened).split('.')[0] not in self.buffers:
            kind, context, every = XSS, 'html', True
        elif name == 'eval' and ('engine' in owner or 'scriptengine' in path):
            kind, index, context = CODE, 0, 'code'
        elif name in EL_CALLS:
            kind, index, context = EL, 0, 'code'
        elif name in EL_OWNED and EL_OWNERS.search(owner):
            kind, index, context = EL, 0, 'code'
        elif name == 'evaluate' and 'velocity' in owner:
            kind, index, context = TEMPLATE, -1, 'code'
        elif new and klass == 'template':
            kind, index, context = TEMPLATE, 1, 'code'
        elif name in XXE_CALLS and (XXE_OWNERS.search(path) or owner in self.parsers):
            kind, index, context = XXE, 0, 'code'
        elif new and klass in UNPACK_CLASSES:
            kind, index, context = UNPACK, 0, 'code'
        elif name == 'fromxml' or (name == 'load' and 'yaml' in path):
            kind, index, context = UNPACK, 0, 'code'
        elif new and klass in FETCH_CLASSES:
            kind, index, context = FETCH, 0, 'url'
        elif name == 'create' and owner in ('uri',):
            kind, index, context = FETCH, 0, 'url'
        elif name in FETCH_CALLS and ('resttemplate' in path or 'webclient' in path or 'httpclient' in path or name in ('openconnection', 'openstream')):
            kind, index, context = FETCH, 0, 'url'

        if kind is None:
            return

        arguments = self.commas(opened + 1, close)

        if not arguments or arguments[0][1] <= arguments[0][0]:
            return

        if any_arg:
            chosen = next(((a, b) for a, b in arguments if (line := self.taint(a, b, env)) is not None and not self.sanitised(a, b, context)), None)

            if chosen is not None:
                self.record(kind, self.code[start].line, self.taint(chosen[0], chosen[1], env))

            return

        if every:
            for begin, stop in arguments:
                line = next((found for a, b in self.split(begin, stop, {'+'}) if (found := self.taint(a, b, env)) is not None and not self.sanitised(a, b, context)), None)

                if line is not None:
                    self.record(kind, self.code[start].line, line)
                    return

            return

        if not -len(arguments) <= index < len(arguments):
            return

        chosen = arguments[index]

        if context == 'url' and self.fixed_target(chosen[0], chosen[1]):
            return

        line = next((found for a, b in self.split(chosen[0], chosen[1], {'+'}) if (found := self.taint(a, b, env)) is not None and not self.sanitised(a, b, context)), None)

        if line is not None:
            self.record(kind, self.code[start].line, line)

    def fixed_target(self, start: int, end: int) -> bool:
        """
        A request or redirect whose leading string literal pins the host or
        keeps it on this site, so the request data after it can choose only
        the path or the query, not where the request goes. A lead of only
        slashes (`//`), a bare scheme (`https:`) or a scheme with no host yet
        does not count, since those let the tainted part supply the host.
        """

        while start < end and self.is_(start, '('):
            start += 1

        if start >= end or self.code[start].kind != 'string':
            return False

        lead = self.code[start].value

        return bool(re.match(r'\s*[a-z][a-z0-9+.-]*://[^/\s\\]', lead, re.I) or re.match(r'/[^/\\]', lead))

    def to_response(self, start: int, opened: int) -> bool:
        """
        Whether `.write`/`.print(...)` goes to the response, not any object:
        the chain reaches a writer, or the receiver is a response writer.
        """

        path = self.dotted(start, opened)

        if path.startswith('system.'):
            return False

        return 'getwriter' in path or 'getoutputstream' in path or bool(re.search(r'\b(out|writer|pw|resp|response)\b', path))

    def call_open(self, start: int, end: int) -> int:
        at = start

        while at < end:
            if self.code[at].kind == 'name' or self.is_(at, '.'):
                at += 1
            elif self.is_(at, '('):
                return at
            else:
                break

        return -1

    def assignment(self, start: int, end: int, env: Env) -> None:
        """
        Take request data into a local variable (`String q = ...;`) so a
        later use in the same method sees it.
        """

        sign = self.top(start, end, {'=', '+='})

        if sign < 0 or not self.is_(sign, '=', '+=') or self.is_(sign + 1, '=') or self.is_(sign - 1, '!', '<', '>', '+', '-', '*', '/', '%', '&', '|', '^'):
            return

        name_at = sign - 1

        if self.code[name_at].kind != 'name' or self.chain(name_at, sign) != sign:
            return

        name = self.code[name_at].value
        value = (sign + 1, end)
        line = self.taint(value[0], value[1], env)

        if line is not None:
            env[name] = line
        elif self.code[sign].value == '=':
            env.pop(name, None)

        if self.code[sign].value == '=':
            if XXE_OWNERS.search(self.word(name_at - 1)) or XXE_OWNERS.search(self.dotted(*value)):
                self.parsers.add(name)
            else:
                self.parsers.discard(name)

    def record(self, kind: Kind, line: int, source: int) -> None:
        if len(self.found) < MAX_FINDINGS:
            self.found.setdefault((line, id(kind)), {'kind': kind, 'line': line, 'source': source, 'call': kind.title, 'function': self.function})


def java_flows(text: str) -> List[Dict[str, Any]]:
    """
    Each weak use of request data in a Java file. Any runtime error from a
    pathological file becomes a `ValueError`, like the other analyzers, so
    one file never aborts the scan of a whole archive.

    Raises:
        ValueError: The file cannot be parsed as Java.
    """

    try:
        return Source(text).run()
    except (ValueError, RecursionError, IndexError, KeyError) as error:
        raise ValueError('not readable Java') from error
