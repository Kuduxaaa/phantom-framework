"""
Data flow in Python source (`docs/guides/findings.md`, "Source code"):
what a request brings, followed inside each function, and into a plain
module-level function it is passed to, to a call that must not receive
it as is. The code is parsed, never run.

A call like `helper(request.args["q"])` walks `helper`'s own body with
its matching parameter seeded as tainted, so a handler that forwards
the value to a function it defines is not missed just because that
function never names `request` itself; a value returned from a tainted
call, a method call (`self.foo(...)`), or one passed through `*args`
or `**kwargs`, is not followed. The source stays whichever line the
caller's own value came from, however many calls it crossed to get
there.

It reports only what it can follow. A value is dropped when it passes a
conversion (`int`), an escape, a check against a list of allowed values or
an unknown function, so a weakness that spans more than this is missed
rather than guessed. Every result names the line of the call and of the
source.
"""

import ast

from dataclasses import dataclass
from typing import Any, Dict, Iterable, List, Optional, Union


REQUEST_NAMES = {'request', 'req', 'r', 'flask_request'}

REQUEST_PARTS = {'args', 'form', 'values', 'json', 'data', 'cookies', 'headers', 'files', 'query', 'query_params', 'path_params', 'query_string', 'match_info', 'rel_url', 'GET', 'POST', 'body', 'raw_path', 'get_json', 'get_data', 'post', 'text', 'read', 'form_data', 'url', 'path', 'full_path'}

TELLING = {'args', 'form', 'query', 'query_params', 'path_params', 'match_info', 'GET', 'POST', 'get_json', 'rel_url', 'cookies', 'headers', 'json', 'post'}

HANDLER_PARTS = {'path', 'headers', 'rfile'}

ROUTES = {'route', 'get', 'post', 'put', 'patch', 'delete', 'api_route', 'websocket'}

KEEPS = {'str', 'bytes', 'list', 'dict', 'tuple', 'set', 'sorted', 'reversed', 'parse_qs', 'parse_qsl', 'unquote', 'unquote_plus', 'urlparse', 'urlsplit', 'urljoin', 'loads', 'b64decode', 'join', 'Path', 'PurePath', 'next', 'iter', 'enumerate', 'zip', 'max', 'min', 'fsdecode', 'abspath', 'normpath', 'deepcopy', 'copy', 'gettext'}

BREAKS = {'isdigit', 'isalnum', 'isnumeric', 'isdecimal', 'isidentifier', 'startswith', 'endswith', 'count', 'find', 'index', 'hexdigest', 'digest', 'fileno'}

GUARDS = {'isdigit', 'isalnum', 'isnumeric', 'isdecimal', 'isidentifier', 'match', 'fullmatch', 'is_relative_to', 'url_has_allowed_host_and_scheme', 'is_safe_url'}

HTTP_METHODS = {'get', 'post', 'put', 'patch', 'delete', 'head', 'request', 'stream', 'urlopen'}

FRAMEWORKS = {'flask', 'fastapi', 'starlette', 'django', 'rest_framework', 'aiohttp', 'sanic', 'quart', 'bottle', 'litestar', 'werkzeug', 'falcon', 'tornado', 'pyramid'}

SUBPROCESS = {'run', 'call', 'check_call', 'check_output', 'Popen'}

MAX_PROPAGATION_DEPTH = 20
"""
Calls followed from a handler into a function it defines, at most.
Plain code never nests this deep; the cap is only so a cycle this
module's own guard somehow missed cannot recurse forever.
"""


@dataclass(frozen=True)
class Kind:
    title:       str
    cwe:         str
    severity:    str
    remediation: str


SQL = Kind('SQL injection in source code', 'CWE-89', 'high', 'Pass the value as a query parameter, not as part of the SQL text. For names of columns, choose from a fixed list.')

COMMAND = Kind('Command injection in source code', 'CWE-78', 'high', 'Call the program with a list of arguments and without a shell.')

CODE = Kind('Code injection in source code', 'CWE-95', 'high', 'Do not evaluate input; parse it with a format such as JSON.')

UNPACK = Kind('Unsafe deserialization in source code', 'CWE-502', 'high', 'Use a data-only format such as JSON, or `yaml.safe_load`.')

READ = Kind('Path traversal in source code', 'CWE-22', 'high', 'Resolve the path and check that it stays in the intended folder, or look the file up by an id.')

FETCH = Kind('Server-side request forgery in source code', 'CWE-918', 'high', 'Allow only known hosts, and refuse private addresses after the name is resolved and on every redirect.')

TEMPLATE = Kind('Template injection in source code', 'CWE-1336', 'high', 'Keep templates fixed and pass the value as a variable.')

REDIRECT = Kind('Open redirect in source code', 'CWE-601', 'medium', 'Redirect only to paths of this site or to known hosts.')

XXE = Kind('XML external entity injection in source code', 'CWE-611', 'high', 'Parse untrusted XML with entity resolution and DTD loading off (`lxml.etree.XMLParser(resolve_entities=False, no_network=True)`), or use `defusedxml`; lxml resolves entities by default.')

LDAP = Kind('LDAP injection in source code', 'CWE-90', 'high', 'Escape the value for the LDAP filter with `ldap.filter.escape_filter_chars`, or look the entry up by a fixed attribute instead of building the filter from the request.')

XPATH = Kind('XPath injection in source code', 'CWE-643', 'high', 'Do not build the XPath expression from the request; keep the query fixed and pass the value as an XPath variable (`tree.xpath("//u[@n=$n]", n=value)`), or match it against a known set first.')

LDAP_SEARCHES = {'search_s', 'search_ext_s', 'search_st'}
"""
python-ldap synchronous searches. The filter string is the third
argument; the `_s` suffix keeps these distinct from unrelated `search`
methods, so a filter built from the request is an LDAP injection.
"""


Function = Union[ast.FunctionDef, ast.AsyncFunctionDef]

RESOLVERS = {'resolve', 'realpath', 'abspath', 'normpath'}

LXML_MODULES = {'lxml.etree', 'lxml.objectify'}
"""
XML parsers that resolve entities and load DTDs by default, so request
data reaching them is an external-entity injection. The stdlib `xml`
parsers refuse entities by default and are not flagged.
"""

XML_PARSERS = {'fromstring', 'XML', 'fromstringlist', 'parse'}


class Env(dict):
    """
    Names that hold request data, each with the line it came from, plus
    the names proved to hold a path with `..` resolved away.
    """

    def __init__(self, *args: Any, resolved: Optional[Iterable[str]] = None) -> None:
        super().__init__(*args)
        self.resolved: set = set(resolved) if resolved else set()

    def copy(self) -> 'Env':
        return Env(self, resolved=self.resolved)


def resolver(value: Optional[ast.AST]) -> bool:
    """
    Whether a value is a path its own outer call has resolved.
    """

    if not isinstance(value, ast.Call):
        return False

    if isinstance(value.func, ast.Attribute):
        return value.func.attr in RESOLVERS

    return isinstance(value.func, ast.Name) and value.func.id in RESOLVERS


def dotted(node: ast.AST) -> str:
    """
    `a.b.c` of a name or attribute chain; empty for anything else.
    """

    parts: List[str] = []

    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value

    if not isinstance(node, ast.Name):
        return ''

    return '.'.join([node.id, *reversed(parts)])


def own_request(tree: ast.Module) -> bool:
    """
    Whether `Request` is this project's own class, not a web framework's.
    """

    for item in ast.walk(tree):
        if isinstance(item, ast.ClassDef) and item.name == 'Request':
            return True

        if isinstance(item, ast.ImportFrom) and any((name.asname or name.name) == 'Request' for name in item.names):
            return (item.module or '').split('.')[0] not in FRAMEWORKS

    return False


def xml_sinks(tree: ast.Module) -> tuple:
    """
    The local names that stand for an lxml XML parser: modules used as
    `name.fromstring(...)`, and functions imported straight. Built from
    the imports so an lxml parser is told from the safe stdlib one that
    shares its name.
    """

    modules: set = set()
    functions: set = set()

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name in LXML_MODULES:
                    modules.add(alias.asname or alias.name)
        elif isinstance(node, ast.ImportFrom):
            if node.module == 'lxml':
                modules.update(alias.asname or alias.name for alias in node.names if alias.name in ('etree', 'objectify'))
            elif node.module in LXML_MODULES:
                functions.update(alias.asname or alias.name for alias in node.names if alias.name in XML_PARSERS)

    return modules, functions


def incoming(annotation: str) -> bool:
    """
    Whether a parameter's type is a request a server received, not one
    about to be sent.
    """

    owner, _, last = annotation.strip('"\'').rpartition('.')

    return last in ('Request', 'HttpRequest', 'BaseRequest', 'WebSocket') and owner not in ('httpx', 'requests', 'urllib.request')


def names_in(node: ast.AST) -> set:
    return {item.id for item in ast.walk(node) if isinstance(item, ast.Name)}


def weak_match(call: ast.Call) -> bool:
    """
    Whether a guard is a `match` with a literal pattern that is not anchored
    at the end. `re.match` and a compiled pattern's `.match` only anchor the
    start, so `re.match(r'[a-z]+', value)` leaves the rest of the value free
    (`abc; drop` passes); it does not make the value safe, unlike `fullmatch`
    or a pattern ending in `$` or `\\Z`. A pattern that is not a plain string
    literal is left to the caller's usual handling.
    """

    if dotted(call.func).rpartition('.')[2] != 'match':
        return False

    pattern = call.args[0] if call.args else None

    return isinstance(pattern, ast.Constant) and isinstance(pattern.value, str) and not pattern.value.endswith(('$', '\\Z'))


def opening(node: ast.AST, whole: bool) -> List[ast.AST]:
    """
    The parts of a built address that decide where it leads: what comes
    before a written-out host, or, when `whole` is false, before a
    written-out path of this site.
    """

    parts: List[ast.AST] = []
    waiting = [node]

    while waiting:
        item = waiting.pop(0)

        if isinstance(item, ast.BinOp) and isinstance(item.op, ast.Add):
            waiting[:0] = [item.left, item.right]
        elif isinstance(item, ast.JoinedStr):
            waiting[:0] = item.values
        elif isinstance(item, ast.Constant) and isinstance(item.value, str):
            text = item.value
            host = '://' in text and len(text.split('://', 1)[1]) > 0

            if host or parts or (not whole and text.startswith('/') and text[1:2] not in ('', '/', '\\')):
                break
        else:
            parts.append(item)

    return parts


def leaves(body: List[ast.stmt]) -> bool:
    """
    Whether a branch never goes on to what follows it.
    """

    last = body[-1]

    return isinstance(last, (ast.Return, ast.Raise, ast.Continue, ast.Break)) or (
        isinstance(last, ast.Expr) and isinstance(last.value, ast.Call) and dotted(last.value.func).rpartition('.')[2] in ('abort', 'exit')
    )


class Flow:
    """
    One function: names that hold request data, with the line it came from.
    """

    def __init__(
        self, function: Function, handler: bool, foreign: bool = False, xml: tuple = (frozenset(), frozenset()),
        functions_by_name: Optional[Dict[str, Function]] = None, visiting: Optional[set] = None, depth: int = 0,
    ):
        self.handler = handler
        self.foreign = foreign
        self.found: List[Dict[str, Any]] = []
        self.requests = set()
        self.clients = set()
        self.xml_modules, self.xml_functions = xml
        self.functions_by_name = functions_by_name or {}
        self.visiting = set() if visiting is None else visiting
        self.depth = depth
        parameters = [*function.args.posonlyargs, *function.args.args, *function.args.kwonlyargs]
        used = {(item.value.id, item.attr) for item in ast.walk(function) if isinstance(item, ast.Attribute) and isinstance(item.value, ast.Name)}

        assigned = {item.id for item in ast.walk(function) if isinstance(item, ast.Name) and isinstance(item.ctx, ast.Store)}

        for name in (REQUEST_NAMES & {pair[0] for pair in used}) - assigned:
            parameter = next((item for item in parameters if item.arg == name), None)

            if parameter is not None and parameter.annotation is not None and (not incoming(ast.unparse(parameter.annotation)) or (foreign and '.' not in ast.unparse(parameter.annotation))):
                continue

            if name in ('request', 'flask_request') or (parameter is not None and any((name, part) in used for part in TELLING)):
                self.requests.add(name)

        self.env: Env = self.route_values(function, parameters)

    def route_values(self, function: Function, parameters: List[ast.arg]) -> Env:
        """
        Text parameters of a function that serves an address.
        """

        routes = [item for item in function.decorator_list if isinstance(item, ast.Call) and isinstance(item.func, ast.Attribute) and item.func.attr in ROUTES and item.args and isinstance(item.args[0], ast.Constant) and str(item.args[0].value).startswith('/')]

        if not routes:
            return Env()

        typed = ' '.join(str(item.args[0].value) for item in routes)
        found = Env()

        for item in parameters:
            kind = ast.unparse(item.annotation) if item.annotation is not None else ''
            plain = not kind or kind in ('str', 'Optional[str]', 'str | None', 'None | str')

            if plain and item.arg not in ('self', *self.requests) and f':{item.arg}>' not in typed.replace('path:', '').replace('string:', ''):
                found[item.arg] = item.lineno

        return found

    def source(self, node: ast.AST) -> Optional[int]:
        """
        The line of request data read right here.
        """

        if isinstance(node, ast.Attribute):
            if isinstance(node.value, ast.Name) and node.value.id in self.requests and node.attr in REQUEST_PARTS:
                return node.lineno

            if self.handler and isinstance(node.value, ast.Name) and node.value.id == 'self' and node.attr in HANDLER_PARTS:
                return node.lineno

        return None

    def taint(self, node: Optional[ast.AST], env: Env) -> Optional[int]:
        """
        The line the request data in this value came from, if any.
        """

        if node is None or isinstance(node, ast.Constant):
            return None

        if (line := self.source(node)) is not None:
            return line

        if isinstance(node, ast.Name):
            return env.get(node.id)

        if isinstance(node, (ast.Attribute, ast.Subscript, ast.Starred, ast.Await, ast.FormattedValue, ast.NamedExpr)):
            return self.taint(node.value, env)

        if isinstance(node, ast.JoinedStr):
            return self.any(node.values, env)

        if isinstance(node, ast.BinOp):
            return self.any([node.left, node.right], env)

        if isinstance(node, ast.BoolOp):
            return self.any(node.values, env)

        if isinstance(node, ast.IfExp):
            body, other = env.copy(), env.copy()
            self.guard(node.test, body, True)
            self.guard(node.test, other, False)

            return self.taint(node.body, body) or self.taint(node.orelse, other)

        if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
            return self.any(node.elts, env)

        if isinstance(node, ast.Dict):
            return self.any(node.values, env)

        if isinstance(node, (ast.ListComp, ast.SetComp, ast.GeneratorExp)):
            inner = env.copy()

            for loop in node.generators:
                self.bind(loop.target, self.taint(loop.iter, inner), inner)

                for test in loop.ifs:
                    self.guard(test, inner, True)

            return self.taint(node.elt, inner)

        if isinstance(node, ast.DictComp):
            inner = env.copy()

            for loop in node.generators:
                self.bind(loop.target, self.taint(loop.iter, inner), inner)

                for test in loop.ifs:
                    self.guard(test, inner, True)

            return self.taint(node.value, inner)

        if isinstance(node, ast.Call):
            name = node.func.attr if isinstance(node.func, ast.Attribute) else getattr(node.func, 'id', '')

            if name in BREAKS:
                return None

            if isinstance(node.func, ast.Attribute) and (line := self.taint(node.func, env)) is not None:
                return line

            if name in KEEPS or name == 'format':
                return self.any([*node.args, *(item.value for item in node.keywords)], env)

        return None

    def any(self, nodes: Iterable[ast.AST], env: Env) -> Optional[int]:
        return next((line for node in nodes if (line := self.taint(node, env)) is not None), None)

    def bind(self, target: ast.AST, line: Optional[int], env: Env) -> None:
        if isinstance(target, ast.Name):
            if line is None:
                env.pop(target.id, None)
            else:
                env[target.id] = line
        elif isinstance(target, (ast.Tuple, ast.List)):
            for item in target.elts:
                self.bind(item, line, env)
        elif isinstance(target, ast.Starred):
            self.bind(target.value, line, env)

    def guard(self, test: ast.AST, env: Env, holds: bool) -> None:
        """
        Drop the names a test proves harmless when it is `holds`.
        """

        if isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not):
            self.guard(test.operand, env, not holds)
        elif isinstance(test, ast.BoolOp) and isinstance(test.op, ast.And if holds else ast.Or):
            for item in test.values:
                self.guard(item, env, holds)
        elif isinstance(test, ast.Compare) and len(test.ops) == 1 and isinstance(test.ops[0], ast.In if holds else ast.NotIn):
            for name in names_in(test.left):
                env.pop(name, None)
        elif isinstance(test, ast.Compare) and len(test.ops) == 1 and isinstance(test.ops[0], ast.Eq if holds else ast.NotEq):
            # Equality constrains a value only against the side that is not itself
            # request-derived, and either side may be the literal (Yoda form).
            left, right = test.left, test.comparators[0]
            left_safe, right_safe = self.taint(left, env) is None, self.taint(right, env) is None

            if right_safe:
                for name in names_in(left):
                    env.pop(name, None)

            if left_safe:
                for name in names_in(right):
                    env.pop(name, None)
        elif holds and isinstance(test, ast.Call) and dotted(test.func).rpartition('.')[2] in GUARDS and not weak_match(test):
            if dotted(test.func).rpartition('.')[2] == 'is_relative_to' and not self.resolved_path(test, env):
                return

            for name in names_in(test):
                env.pop(name, None)

    def resolved_path(self, test: ast.Call, env: Env) -> bool:
        """
        Whether the value `is_relative_to` checks had its `..` resolved
        first, so the lexical check is sound. Without it the check passes
        a path that climbs out of the folder, so the taint must stay.
        """

        receiver = test.func.value if isinstance(test.func, ast.Attribute) else None

        return resolver(receiver) or (isinstance(receiver, ast.Name) and receiver.id in env.resolved)

    def sink(self, call: ast.Call, env: Env) -> None:
        """
        Record a call that receives request data it must not.
        """

        name = dotted(call.func)
        owner, _, last = name.rpartition('.')
        last = last or (call.func.attr if isinstance(call.func, ast.Attribute) else '')
        first = call.args[0] if call.args else next((item.value for item in call.keywords if item.arg in ('url', 'args', 'sql', 'query', 'source', 'file', 'location')), None)

        if first is None:
            return

        near = owner.rpartition('.')[2].lower()
        kind: Optional[Kind] = None

        if last in ('execute', 'executemany', 'executescript', 'execute_sql', 'raw') and isinstance(call.func, ast.Attribute) and not isinstance(first, (ast.List, ast.Tuple, ast.Dict)):
            kind = SQL
        elif name in ('os.system', 'os.popen', 'subprocess.getoutput', 'subprocess.getstatusoutput', 'asyncio.create_subprocess_shell', 'create_subprocess_shell'):
            kind = COMMAND
        elif near == 'subprocess' and last in SUBPROCESS and any(item.arg == 'shell' and isinstance(item.value, ast.Constant) and item.value.value is True for item in call.keywords):
            kind = COMMAND
        elif name in ('eval', 'exec'):
            kind = CODE
        elif name in ('pickle.loads', 'pickle.load', 'cPickle.loads', 'dill.loads', 'marshal.loads', 'jsonpickle.decode', 'yaml.unsafe_load') or (name == 'yaml.load' and 'Safe' not in ast.unparse(call)):
            kind = UNPACK
        elif name in ('open', 'io.open', 'aiofiles.open', 'send_file', 'flask.send_file', 'FileResponse', 'web.FileResponse', 'shutil.rmtree', 'os.remove', 'os.unlink'):
            kind = READ
        elif last in ('read_text', 'read_bytes', 'write_text', 'write_bytes', 'unlink') and isinstance(call.func, ast.Attribute):
            kind, first = READ, call.func.value
        elif name in ('render_template_string', 'flask.render_template_string', 'jinja2.Template', 'Template') or last == 'from_string':
            kind = TEMPLATE
        elif last in ('redirect', 'RedirectResponse', 'HTTPFound', 'HTTPSeeOther', 'HttpResponseRedirect'):
            kind = REDIRECT
        elif (last in XML_PARSERS and owner in self.xml_modules) or (not owner and last in self.xml_functions):
            kind = XXE
        elif last in LDAP_SEARCHES and isinstance(call.func, ast.Attribute):
            found = call.args[2] if len(call.args) > 2 else next((item.value for item in call.keywords if item.arg == 'filterstr'), None)

            if found is not None:
                kind, first = LDAP, found
        elif last == 'xpath' and isinstance(call.func, ast.Attribute):
            kind = XPATH
        elif last in HTTP_METHODS and (near in ('requests', 'httpx', 'http') or near.endswith(('session', 'client')) or owner in self.clients or last == 'urlopen'):
            first = call.args[1] if last in ('request', 'stream') and len(call.args) > 1 else first
            kind = FETCH

        if kind is None:
            return

        line = self.any(opening(first, kind is FETCH), env) if kind in (FETCH, REDIRECT) else self.taint(first, env)

        if line is not None:
            self.found.append({'kind': kind, 'line': call.lineno, 'source': line, 'call': name or last})

    def propagate(self, call: ast.Call, env: Env) -> None:
        """
        When this call reaches a plain function this module defines at
        top level, and a tainted argument is passed to it, walk that
        function's body with its matching parameters seeded as tainted.

        Guarded against a cycle (a function already being walked higher
        on this same call chain) and bounded in depth; a finding this
        finds is stamped with the function it is really in, not this
        one, so a report never names the wrong function.
        """

        if self.depth >= MAX_PROPAGATION_DEPTH or not isinstance(call.func, ast.Name):
            return

        target = self.functions_by_name.get(call.func.id)

        if target is None or id(target) in self.visiting:
            return

        seeded = tainted_parameters(call, target, env, self.taint)

        if not seeded:
            return

        self.visiting.add(id(target))

        try:
            nested = Flow(target, False, self.foreign, (self.xml_modules, self.xml_functions), self.functions_by_name, self.visiting, self.depth + 1)
            nested.env.update(seeded)
            nested.walk(target.body, nested.env)

            for item in nested.found:
                self.found.append({**item, 'function': item.get('function') or f'{target.name}()'})
        finally:
            self.visiting.discard(id(target))

    def calls(self, node: ast.AST, env: Env) -> None:
        """
        Check every call of an expression, without entering definitions.
        """

        if isinstance(node, (ast.ListComp, ast.SetComp, ast.GeneratorExp, ast.DictComp)):
            env = env.copy()

            for loop in node.generators:
                self.bind(loop.target, self.taint(loop.iter, env), env)

                for test in loop.ifs:
                    self.guard(test, env, True)

        if isinstance(node, ast.IfExp):
            body, other = env.copy(), env.copy()
            self.guard(node.test, body, True)
            self.guard(node.test, other, False)
            self.calls(node.test, env)
            self.calls(node.body, body)
            self.calls(node.orelse, other)

            return

        if isinstance(node, ast.Call):
            self.sink(node, env)
            self.propagate(node, env)

        for child in ast.iter_child_nodes(node):
            self.calls(child, env)

    def walk(self, body: List[ast.stmt], env: Env) -> None:
        for item in body:
            self.step(item, env)

    def merge(self, env: Env, branches: List[Env]) -> None:
        """
        After branches: a name holds request data if it does in any, and
        counts as resolved only where every branch left it resolved.
        """

        env.clear()
        env.resolved = set.intersection(*(branch.resolved for branch in branches)) if branches else set()

        for branch in branches:
            env.update(branch)

    def step(self, item: ast.stmt, env: Env) -> None:
        if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            return

        if isinstance(item, ast.If):
            self.calls(item.test, env)
            body, other = env.copy(), env.copy()
            self.guard(item.test, body, True)
            self.guard(item.test, other, False)
            self.walk(item.body, body)
            self.walk(item.orelse, other)
            self.merge(env, [branch for branch, stays in ((body, not leaves(item.body)), (other, not item.orelse or not leaves(item.orelse))) if stays])
        elif isinstance(item, (ast.For, ast.AsyncFor, ast.While)):
            loop = env.copy()

            if isinstance(item, ast.While):
                self.calls(item.test, env)
            else:
                self.calls(item.iter, env)
                self.bind(item.target, self.taint(item.iter, env), loop)

            self.walk(item.body, loop)
            self.walk(item.orelse, env)
            self.merge(env, [env.copy(), loop])
        elif isinstance(item, (ast.With, ast.AsyncWith)):
            for part in item.items:
                self.calls(part.context_expr, env)

                made = part.context_expr

                if isinstance(made, ast.Call) and isinstance(part.optional_vars, ast.Name) and dotted(made.func).endswith(('Session', 'Client')):
                    self.clients.add(part.optional_vars.id)

                if part.optional_vars is not None:
                    self.bind(part.optional_vars, None, env)

            self.walk(item.body, env)
        elif isinstance(item, ast.Try):
            before = env.copy()
            self.walk(item.body, env)
            branches = [env.copy()]

            for handler in item.handlers:
                branch = before.copy()
                branch.update(env)
                branch.resolved |= env.resolved
                self.walk(handler.body, branch)

                if not leaves(handler.body):
                    branches.append(branch)

            self.merge(env, branches)
            self.walk([*item.orelse, *item.finalbody], env)
        else:
            self.calls(item, env)

            if isinstance(item, (ast.Assign, ast.AnnAssign)):
                resolved = resolver(item.value)

                for target in item.targets if isinstance(item, ast.Assign) else [item.target]:
                    self.bind(target, self.taint(item.value, env), env)

                    if isinstance(target, ast.Name):
                        env.resolved.add(target.id) if resolved else env.resolved.discard(target.id)
            elif isinstance(item, ast.AugAssign) and isinstance(item.target, ast.Name) and (line := self.taint(item.value, env)) is not None:
                env[item.target.id] = line


def functions(tree: ast.AST, handler: bool = False) -> Iterable[tuple]:
    """
    Every function, and whether its class serves raw HTTP requests.
    """

    for node in ast.iter_child_nodes(tree):
        if isinstance(node, ast.ClassDef):
            yield from functions(node, any('RequestHandler' in dotted(base) for base in node.bases))
        else:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                yield node, handler

            yield from functions(node, handler)


def tainted_parameters(call: ast.Call, target: Function, env: Env, taint: Any) -> Dict[str, int]:
    """
    `{parameter name: source line}` for each of `target`'s own
    parameters a tainted argument of `call` would bind, matched the way
    Python itself binds them: position first, then keyword. A `*args`
    spread breaks the positional correspondence from that point on, so
    nothing past it is guessed at; a `**kwargs` spread is skipped the
    same way.
    """

    seeded: Dict[str, int] = {}
    positional = [*target.args.posonlyargs, *target.args.args]

    for index, arg in enumerate(call.args):
        if isinstance(arg, ast.Starred) or index >= len(positional):
            break

        if (line := taint(arg, env)) is not None:
            seeded[positional[index].arg] = line

    for keyword in call.keywords:
        if keyword.arg is None:
            continue

        if (line := taint(keyword.value, env)) is not None:
            seeded[keyword.arg] = line

    return seeded


def module_functions(tree: ast.Module) -> Dict[str, Function]:
    """
    Plain, module-level functions by name, for a call elsewhere in the
    file to resolve to. A name defined more than once is left out of
    the map rather than guessed at: at runtime a call reaches whichever
    definition ran last, which this does not try to work out.
    """

    by_name: Dict[str, Function] = {}
    ambiguous: set = set()

    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            if node.name in by_name:
                ambiguous.add(node.name)

            by_name[node.name] = node

    for name in ambiguous:
        del by_name[name]

    return by_name


def python_flows(text: str) -> List[Dict[str, Any]]:
    """
    Request data that reaches a dangerous call, in line order.

    Raises:
        ValueError: The text is not Python this version can parse.
    """

    try:
        tree = ast.parse(text)
        foreign = own_request(tree)
        xml = xml_sinks(tree)
        by_name = module_functions(tree)
        found: Dict[tuple, Dict[str, Any]] = {}

        for function, handler in functions(tree):
            flow = Flow(function, handler, foreign, xml, functions_by_name=by_name)

            if not (flow.requests or flow.env or handler):
                continue

            flow.walk(function.body, flow.env)

            for item in flow.found:
                found.setdefault((item['line'], item['kind']), {**item, 'function': item.get('function') or f'{function.name}()'})
    except (SyntaxError, ValueError, RecursionError, MemoryError) as error:
        raise ValueError('not readable Python') from error

    return [found[key] for key in sorted(found, key=lambda key: key[0])]
