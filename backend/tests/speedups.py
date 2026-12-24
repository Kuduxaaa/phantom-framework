"""
Work every test would repeat, done once per run.

Each test starts a whole application on a database of its own. Three
parts of that give the same result every time, so they are kept:

- the empty SQLite database with all tables: tests get a copy;
- the description of each MCP tool (its argument model and schema),
  which depends on the tool's source only;
- parsed YAML of the built-in signatures and skills, by its text. Every
  caller gets objects of its own.

What a test runs against is unchanged; only the time is.
"""

import atexit
import copy
import pickle
import shutil
import tempfile

from pathlib import Path
from typing import Any, Awaitable, Callable, Dict, Optional

import yaml

from mcp.server.mcpserver.tools.base import Tool


SQLITE = 'sqlite+aiosqlite:///'

MAX_PARSED = 512

_template: Optional[Path] = None
_tools: Dict[tuple, Tool] = {}
_parsed: Dict[tuple, bytes] = {}
_installed = False


async def fresh_schema(url: str, build: Callable[[str], Awaitable[None]]) -> None:
    """
    Give a new database all tables.

    Args:
        url: Database URL. Anything but a SQLite file that does not exist
            yet is built in place.
        build: Creates all tables in the database at a URL.
    """

    global _template

    target = Path(url[len(SQLITE):]) if url.startswith(SQLITE) else None

    if target is None or target.exists():
        await build(url)

        return

    if _template is None:
        folder = Path(tempfile.mkdtemp(prefix='phantom-schema-'))
        atexit.register(shutil.rmtree, folder, True)
        await build(f'{SQLITE}{(folder / "template.db").as_posix()}')
        _template = folder / 'template.db'

    shutil.copyfile(_template, target)


def install() -> None:
    """
    Keep tool descriptions and parsed YAML from now on.
    """

    global _installed

    if _installed:
        return

    _installed = True
    describe = Tool.from_function.__func__
    load = yaml.load

    def from_function(cls: type, fn: Callable[..., Any], name: Optional[str] = None, **options: Any) -> Tool:
        source = getattr(getattr(fn, '__wrapped__', None), '__code__', None)

        if source is None:
            return describe(cls, fn, name=name, **options)

        key = (cls, source, name, repr(sorted(options.items())))
        known = _tools.get(key)

        if known is None:
            known = _tools[key] = describe(cls, fn, name=name, **options)

        return known.model_copy(update={'fn': fn, 'parameters': copy.deepcopy(known.parameters), 'meta': copy.deepcopy(known.meta)})

    def remembered(stream: Any, Loader: Any) -> Any:
        if not isinstance(stream, str):
            return load(stream, Loader)

        key = (Loader, stream)

        if key not in _parsed:
            if len(_parsed) >= MAX_PARSED:
                _parsed.clear()

            _parsed[key] = pickle.dumps(load(stream, Loader))

        return pickle.loads(_parsed[key])

    Tool.from_function = classmethod(from_function)
    yaml.load = remembered
