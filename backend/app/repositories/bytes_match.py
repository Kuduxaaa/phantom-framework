"""
A byte-substring test that works on SQLite and PostgreSQL.

SQLite's LIKE does not match inside BLOBs, and PostgreSQL has no
`instr`; `ContainsBytes` compiles to `instr` on SQLite and `position` on
PostgreSQL. Both sides are lowered first, so ASCII letters match in
either case, as everywhere else in the history search.
"""

from typing import Any

from sqlalchemy import Boolean, ColumnElement, LargeBinary, literal
from sqlalchemy.ext.compiler import compiles
from sqlalchemy.sql.expression import FunctionElement


class ContainsBytes(FunctionElement):
    """
    Whether a binary column contains a byte string, ASCII case ignored.
    """

    type = Boolean()
    inherit_cache = True
    name = 'contains_bytes'


@compiles(ContainsBytes)
def _default(element: ContainsBytes, compiler: Any, **kw: Any) -> str:
    column, needle = list(element.clauses)

    return f'instr(lower(CAST({compiler.process(column, **kw)} AS TEXT)), lower(CAST({compiler.process(needle, **kw)} AS TEXT))) > 0'


@compiles(ContainsBytes, 'postgresql')
def _postgresql(element: ContainsBytes, compiler: Any, **kw: Any) -> str:
    column, needle = list(element.clauses)

    return f"position(lower(encode({compiler.process(needle, **kw)}, 'escape')) in lower(encode({compiler.process(column, **kw)}, 'escape'))) > 0"


def contains_bytes(column: Any, needle: bytes) -> ColumnElement:
    """
    `column` contains `needle`, whatever the case of ASCII letters.
    """

    return ContainsBytes(column, literal(needle, LargeBinary()))
