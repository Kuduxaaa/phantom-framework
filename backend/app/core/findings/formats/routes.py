"""
Routes a Python or JavaScript/TypeScript web application defines
(`docs/guides/findings.md`, "Source code"): a Flask or FastAPI
decorator, or a call on an Express app or router made directly in the
file, naming a path and the function behind it. The code is parsed,
never run.

This is not a weakness by itself, so it never becomes a finding: it
exists to be compared against what a scan actually reached (a route
defined but never reached, or an endpoint reached that no reviewed
file defines), the one slice of that comparison this checks for
today. A route named dynamically, or one this does not recognise, is
left out rather than guessed at; Flask's class-based views, FastAPI's
`include_router` mounting under a prefix, Express's chained
`.route(path).get(...)` form and its `.use()` sub-router mounting, an
Express router or app received as a function's own parameter rather
than made in the file with `express()`/`express.Router()`/a directly
imported `Router()`, and every other language, are not read here
either.
"""

import ast
import re

from collections import Counter
from typing import Any, Dict, List, Optional, Set

from app.core.assets.paths import openapi_template
from app.core.findings.formats.jsflow import Script, Token, tokenize


ROUTES = {'route', 'get', 'post', 'put', 'patch', 'delete', 'api_route'}

METHODS = {'get', 'post', 'put', 'patch', 'delete'}

FLASK_PARAM = re.compile(r'<(?:[a-zA-Z_][a-zA-Z0-9_]*:)?[a-zA-Z_][a-zA-Z0-9_]*>')
"""Flask's `<name>` or `<converter:name>` path segment."""

EXPRESS_PARAM = re.compile(r':[a-zA-Z_$][a-zA-Z0-9_$]*')
"""Express's `:name` path segment."""


def path_template(path: str) -> str:
    """
    `path`, a Flask, FastAPI or Express route string, in Phantom's own
    template form (`{id}` for every dynamic segment), so it compares
    against an observed or imported endpoint by the same key.
    """

    return openapi_template(EXPRESS_PARAM.sub('{id}', FLASK_PARAM.sub('{id}', path)))


def methods_of(call: ast.Call, attr: str) -> List[str]:
    """
    The HTTP methods one route decorator serves, upper-cased. `route`
    defaults to `GET` with no `methods=`; `api_route` names no default
    (FastAPI requires one), so it is left out here when `methods=` is
    missing or not a literal list of strings, rather than guessed at.
    """

    if attr in METHODS:
        return [attr.upper()]

    keyword = next((item for item in call.keywords if item.arg == 'methods'), None)

    if keyword is None:
        return ['GET'] if attr == 'route' else []

    if isinstance(keyword.value, (ast.List, ast.Tuple)) and all(isinstance(item, ast.Constant) and isinstance(item.value, str) for item in keyword.value.elts):
        return [str(item.value).upper() for item in keyword.value.elts]

    return []


def route_decorators(function: ast.AST) -> List[ast.Call]:
    """
    The route-naming decorators of one function: a call on an
    attribute in `ROUTES` whose first argument is a literal path.
    """

    return [
        item for item in function.decorator_list
        if isinstance(item, ast.Call) and isinstance(item.func, ast.Attribute) and item.func.attr in ROUTES
        and item.args and isinstance(item.args[0], ast.Constant) and isinstance(item.args[0].value, str) and item.args[0].value.startswith('/')
    ]


def python_routes(text: str, path: str) -> List[Dict[str, Any]]:
    """
    One row per HTTP method a Flask or FastAPI decorator in `text`
    serves, naming the path template, the function behind it, and
    where it is.

    Raises:
        ValueError: The text is not Python this version can parse.
    """

    try:
        tree = ast.parse(text)
    except (SyntaxError, ValueError, RecursionError, MemoryError) as error:
        raise ValueError('not readable Python') from error

    found: List[Dict[str, Any]] = []

    for node in ast.walk(tree):
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue

        for decorator in route_decorators(node):
            template = path_template(str(decorator.args[0].value))

            for method in methods_of(decorator, decorator.func.attr):
                found.append({'method': method, 'path': template, 'handler': node.name, 'file': path, 'line': node.lineno})

    return found


def _is(token: Optional[Token], kind: str, value: Optional[str] = None) -> bool:
    return token is not None and token.kind == kind and (value is None or token.value == value)


def _token(tokens: List[Token], i: int) -> Optional[Token]:
    return tokens[i] if 0 <= i < len(tokens) else None


def express_routers(tokens: List[Token]) -> Set[str]:
    """
    Identifiers this file binds to an Express app or router made
    directly in it: `express()`, `express.Router()`, or a `Router()`
    imported straight from `express`. A router or app a function
    receives as its own parameter is not traced, and so is not here.
    """

    modules: Set[str] = set()
    router_fns: Set[str] = set()

    for i, token in enumerate(tokens):
        if not _is(token, 'string', 'express'):
            continue

        # const NAME = require('express')
        if _is(_token(tokens, i - 1), 'punct', '(') and _is(_token(tokens, i - 2), 'name', 'require') and _is(_token(tokens, i - 3), 'punct', '=') and _is(_token(tokens, i - 4), 'name'):
            modules.add(tokens[i - 4].value)

        # import NAME from 'express'
        if _is(_token(tokens, i - 1), 'name', 'from') and _is(_token(tokens, i - 2), 'name') and _is(_token(tokens, i - 3), 'name', 'import'):
            modules.add(tokens[i - 2].value)

        # import { Router [as ALIAS] } from 'express'
        if _is(_token(tokens, i - 1), 'name', 'from') and _is(_token(tokens, i - 2), 'punct', '}'):
            for name in _destructured(tokens, i - 2, 'Router'):
                router_fns.add(name)

        # const { Router [as ALIAS] } = require('express')
        if _is(_token(tokens, i - 1), 'punct', '(') and _is(_token(tokens, i - 2), 'name', 'require') and _is(_token(tokens, i - 3), 'punct', '=') and _is(_token(tokens, i - 4), 'punct', '}'):
            for name in _destructured(tokens, i - 4, 'Router'):
                router_fns.add(name)

    routers: Set[str] = set()

    for i, token in enumerate(tokens):
        if token.kind != 'name':
            continue

        eq = _initializer(tokens, i)

        if eq < 0:
            continue

        j = eq + 1
        callee = _token(tokens, j)

        if _is(callee, 'name') and callee.value in modules and _is(_token(tokens, j + 1), 'punct', '(') and _is(_token(tokens, j + 2), 'punct', ')'):
            routers.add(token.value)
        elif _is(callee, 'name') and callee.value in modules and _is(_token(tokens, j + 1), 'punct', '.') and _is(_token(tokens, j + 2), 'name', 'Router') and _is(_token(tokens, j + 3), 'punct', '(') and _is(_token(tokens, j + 4), 'punct', ')'):
            routers.add(token.value)
        elif _is(callee, 'name') and callee.value in router_fns and _is(_token(tokens, j + 1), 'punct', '(') and _is(_token(tokens, j + 2), 'punct', ')'):
            routers.add(token.value)

    return routers


def _initializer(tokens: List[Token], name_index: int) -> int:
    """
    Index of the `=` that initializes the name at `name_index`, skipping
    an optional TypeScript type annotation (`: Type`) in between, or -1
    when there is none immediately after it.
    """

    i = name_index + 1

    if _is(_token(tokens, i), 'punct', ':'):
        i += 1

        while i < len(tokens) and not _is(tokens[i], 'punct', '=') and not _is(tokens[i], 'punct', ';') and not _is(tokens[i], 'punct', ','):
            i += 1

    return i if _is(_token(tokens, i), 'punct', '=') else -1


def _destructured(tokens: List[Token], close: int, wanted: str) -> List[str]:
    """
    The local name(s) a `{ ... }` destructure ending at `close` binds
    `wanted` to: itself, or its `as` alias.
    """

    found = []
    i = close - 1

    while i >= 0 and not _is(tokens[i], 'punct', '{'):
        if _is(tokens[i], 'name', wanted):
            if _is(_token(tokens, i + 1), 'name', 'as') and _is(_token(tokens, i + 2), 'name'):
                found.append(tokens[i + 2].value)
            else:
                found.append(wanted)

        i -= 1

    return found


def _argument_end(tokens: List[Token], open_paren: int) -> int:
    """
    Index just past the `)` that closes the call opening at `open_paren`.
    """

    depth = 0

    for i in range(open_paren, len(tokens)):
        if _is(tokens[i], 'punct', '(') or _is(tokens[i], 'punct', '{') or _is(tokens[i], 'punct', '['):
            depth += 1
        elif _is(tokens[i], 'punct', ')') or _is(tokens[i], 'punct', '}') or _is(tokens[i], 'punct', ']'):
            depth -= 1

            if depth == 0:
                return i + 1

    return len(tokens)


def _handler_of(tokens: List[Token], open_paren: int, close_paren: int) -> str:
    """
    The last top-level argument of a route call, as a dotted name when
    it is one, else a placeholder for an inline function or anything
    else this does not try to resolve.
    """

    depth = 0
    start = open_paren + 1

    for i in range(open_paren + 1, close_paren - 1):
        if _is(tokens[i], 'punct', '(') or _is(tokens[i], 'punct', '{') or _is(tokens[i], 'punct', '['):
            depth += 1
        elif _is(tokens[i], 'punct', ')') or _is(tokens[i], 'punct', '}') or _is(tokens[i], 'punct', ']'):
            depth -= 1
        elif depth == 0 and _is(tokens[i], 'punct', ','):
            start = i + 1

    segment = tokens[start:close_paren - 1]
    names = [token.value for token in segment if token.kind == 'name']

    if segment and all(token.kind == 'name' or _is(token, 'punct', '.') for token in segment):
        return '.'.join(names)

    return '<inline>'


def js_routes(text: str, path: str) -> List[Dict[str, Any]]:
    """
    One row per HTTP method a call on an Express app or router made
    directly in `text` serves, naming the path template, its best-known
    handler, and where it is.

    Raises:
        ValueError: The text is not JavaScript this version can parse.
    """

    try:
        tokens = tokenize(text)
    except (ValueError, RecursionError, IndexError, KeyError) as error:
        raise ValueError('not readable JavaScript') from error

    routers = express_routers(tokens)
    found: List[Dict[str, Any]] = []

    for i, token in enumerate(tokens):
        if not (_is(token, 'name') and token.value in routers):
            continue

        method_token = _token(tokens, i + 2)
        open_paren = i + 3
        path_token = _token(tokens, open_paren + 1)

        if not (_is(_token(tokens, i + 1), 'punct', '.') and _is(method_token, 'name') and method_token.value in METHODS
                and _is(_token(tokens, open_paren), 'punct', '(') and _is(path_token, 'string') and path_token.value.startswith('/')):
            continue

        close_paren = _argument_end(tokens, open_paren)
        template = path_template(path_token.value)
        handler = _handler_of(tokens, open_paren, close_paren)

        found.append({'method': method_token.value.upper(), 'path': template, 'handler': handler, 'file': path, 'line': token.line})

    return found


def python_functions(text: str) -> Set[str]:
    """
    Names only one function of a Python file has.
    """

    names = Counter(node.name for node in ast.walk(ast.parse(text)) if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)))

    return {name for name, count in names.items() if count == 1}


def js_functions(text: str) -> Set[str]:
    """
    Names only one function of a JavaScript file has, declared or
    assigned by that name. A method is left out: a route that names the
    same word means something else.
    """

    script = Script(text)
    tokens = script.code
    declared = {
        token.value for i, token in enumerate(tokens)
        if token.kind == 'name' and (_is(_token(tokens, i - 1), 'name', 'function') or (_is(_token(tokens, i + 1), 'punct', '=') and not _is(_token(tokens, i - 1), 'punct', '.')))
    }

    return declared & set(script.functions_by_name)


def served_by(function: str, routes: List[Dict[str, Any]], own: Set[str]) -> List[Dict[str, str]]:
    """
    The routes one function of a file serves.

    Args:
        function: Its label in a finding, such as `show()`.
        routes: Routes of the same file.
        own: Names only one function of the file has.

    Returns:
        `{method, path}` of each, in order; empty for an inline function,
        a helper, or a name that could mean two functions.
    """

    name = function.removesuffix('()')

    if name not in own:
        return []

    pairs = sorted({(str(item['method']), str(item['path'])) for item in routes if item['handler'] == name})

    return [{'method': method, 'path': path} for method, path in pairs]
