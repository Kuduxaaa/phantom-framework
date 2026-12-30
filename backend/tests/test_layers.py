"""
The layers of the application depend downwards only: the core and the
engines know nothing of storage, services or transports, repositories
nothing of services, and services nothing of the REST or MCP endpoints.
Imports for type checking alone do not count.
"""

import ast

from pathlib import Path
from typing import Iterator, Set, Tuple

import pytest

import app


ROOT = Path(app.__file__).parent

FORBIDDEN = {
    'core':         {'api', 'mcp', 'runtime', 'services', 'repositories', 'database'},
    'engines':      {'api', 'mcp', 'runtime', 'services', 'repositories', 'database'},
    'models':       {'api', 'mcp', 'runtime', 'services', 'repositories'},
    'repositories': {'api', 'mcp', 'runtime', 'services'},
    'schemas':      {'api', 'mcp', 'runtime', 'services', 'repositories'},
    'services':     {'api', 'mcp'},
    'runtime':      {'api', 'mcp'},
}


def type_checking(node: ast.AST) -> bool:
    return isinstance(node, ast.If) and isinstance(node.test, ast.Name) and node.test.id == 'TYPE_CHECKING'


def imported(node: ast.AST) -> Iterator[Tuple[int, str]]:
    """
    (line, module) of every import that runs, also inside functions.
    """

    for child in ast.iter_child_nodes(node):
        if type_checking(child):
            continue

        if isinstance(child, ast.ImportFrom) and child.module:
            yield child.lineno, child.module

            if child.module == 'app':
                yield from ((child.lineno, f'app.{alias.name}') for alias in child.names)

        elif isinstance(child, ast.Import):
            yield from ((child.lineno, alias.name) for alias in child.names)

        yield from imported(child)


@pytest.mark.parametrize('layer', sorted(FORBIDDEN))
def test_a_layer_does_not_reach_up(layer: str) -> None:
    above: Set[str] = FORBIDDEN[layer]
    found = [
        f'{path.relative_to(ROOT).as_posix()}:{line} imports {module}'
        for path in sorted((ROOT / layer).rglob('*.py'))
        for line, module in imported(ast.parse(path.read_text(encoding='utf8')))
        if module.startswith('app.') and module.split('.')[1] in above
    ]

    assert found == []
