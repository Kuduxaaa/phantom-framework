"""
Routes a Python web application defines (`docs/guides/findings.md`,
"Source code"): a Flask or FastAPI decorator naming a path and the
function behind it. The code is parsed, never run.

This is not a weakness by itself, so it never becomes a finding: it
exists to be compared against what a scan actually reached (a route
defined but never reached, or an endpoint reached that no reviewed
file defines), the one slice of that comparison this checks for
today. A decorator naming a path dynamically, or one this does not
recognise, is left out rather than guessed at; Flask's class-based
views, FastAPI's `include_router` mounting under a prefix, and every
other language are not read here either.
"""

import ast
import re

from typing import Any, Dict, List

from app.core.assets.paths import openapi_template


ROUTES = {'route', 'get', 'post', 'put', 'patch', 'delete', 'api_route'}

METHODS = {'get', 'post', 'put', 'patch', 'delete'}

FLASK_PARAM = re.compile(r'<(?:[a-zA-Z_][a-zA-Z0-9_]*:)?[a-zA-Z_][a-zA-Z0-9_]*>')
"""Flask's `<name>` or `<converter:name>` path segment."""


def path_template(path: str) -> str:
    """
    `path`, a Flask or FastAPI route string, in Phantom's own template
    form (`{id}` for every dynamic segment), so it compares against an
    observed or imported endpoint by the same key.
    """

    return openapi_template(FLASK_PARAM.sub('{id}', path))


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
