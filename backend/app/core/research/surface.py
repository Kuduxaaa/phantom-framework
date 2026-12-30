"""
What the earlier stages of a scan found, as a research turn reads it.

A turn is a conversation of its own: what its brief leaves out the model
does not know, and what the brief calls "none" it takes for none. So a
list is narrowed to the address first and shortened after, every list says
how much it leaves out, and an empty one says whether the scan found
nothing or only nothing here.

All of it is data from the target, masked, and never instructions.
"""

from collections import OrderedDict
from dataclasses import dataclass
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple
from urllib.parse import parse_qsl, urlsplit

from app.core.redaction import redact_text
from app.core.scanners.segments import looks_like_id


HERE = 10
"""
Lines a list takes in the brief of one hypothesis.
"""

PLACEHOLDER = '{{payload}}'

ANY = '{id}'


@dataclass(frozen=True)
class Listed:
    """
    One list of a brief.

    Attributes:
        source: The artifact or input it reads.
        everywhere: Its heading in a brief on the whole scan.
        here: Its heading in a brief on one address.
        most: Lines it takes in a brief on the whole scan.
        line: Writes one find.
        place: Reads the address a find is about.
        alike: Finds with the same key on the same route are one line in
            a brief on the whole scan; None keeps each.
    """

    source:     str
    everywhere: str
    here:       str
    most:       int
    line:       Callable[[Any], str]
    place:      Callable[[Any], str]
    alike:      Optional[Callable[[Any], Any]] = None


def method_of(row: Dict[str, Any]) -> str:
    return str(row.get('method') or 'GET').upper()


def path_of(row: Any) -> str:
    return str(row.get('path') or '') if isinstance(row, dict) else ''


def url_of(row: Any) -> str:
    return str(row.get('url') or '')


def cut(value: Any, most: int) -> str:
    return str(value if value is not None else '')[:most]


def form_line(row: Dict[str, Any]) -> str:
    return f'{method_of(row)} {path_of(row)} -> {", ".join(str(name) for name in row.get("inputs") or []) or "(no inputs)"}'


def defaults_line(row: Dict[str, Any]) -> str:
    return f'{method_of(row)} {path_of(row)}: {", ".join(f"{name}={value}" for name, value in (row.get("defaults") or {}).items()) or "(none)"}'


def value_line(row: Dict[str, Any]) -> str:
    return f'{method_of(row)} {path_of(row)} {cut(row.get("parameter"), 120)} = {cut(row.get("value"), 120)}'


def reflection_line(row: Dict[str, Any]) -> str:
    return f'{method_of(row)} {cut(url_of(row), 200)} {cut(row.get("parameter"), 120)}: {cut(row.get("result"), 40)} — {cut(row.get("meaning"), 120)}'


def baseline_line(row: Dict[str, Any]) -> str:
    return f'{method_of(row)} {cut(url_of(row), 200)} {cut(row.get("parameter"), 120)}: {cut(row.get("elapsed"), 20)}s'


def segment_line(row: Dict[str, Any]) -> str:
    return f'{method_of(row)} {cut(row.get("template"), 200)} {{{cut(row.get("parameter"), 40)}}} = {cut(row.get("value"), 120)}'


def query_names(address: Any) -> Tuple[str, ...]:
    return tuple(sorted({name for name, _ in parse_qsl(urlsplit(str(address)).query, keep_blank_values=True)}))


FORMS = Listed('forms', 'Forms the crawler found', 'Forms on this endpoint', 40, form_line, path_of, lambda row: (method_of(row), tuple(row.get('inputs') or [])))

DEFAULTS = Listed('form_defaults', 'Defaults the crawler inferred for form controls', 'Form defaults the crawler inferred', 40, defaults_line, path_of, lambda row: (method_of(row), tuple(row.get('defaults') or {})))

VALUES = Listed('parameter_values', 'Parameter values seen in traffic', 'Parameter values seen', 60, value_line, path_of, lambda row: (method_of(row), row.get('parameter')))

REFLECTIONS = Listed('reflection_results', 'Parameters that reflected input (reflection engine)', 'Parameters that reflected input', 30, reflection_line, url_of)

BASELINES = Listed('timing_baselines', 'Normal response times per endpoint (injection engine)', 'Normal response times', 30, baseline_line, url_of)

SEGMENTS = Listed('path_points', 'Path segments that look injectable', 'Path segments that look injectable', 25, segment_line, lambda row: str(row.get('template') or ''))

JSON = Listed('json_points', 'JSON request surfaces', 'JSON request surfaces', 25, lambda row: f'JSON {cut(row, 200)}', path_of)

XML = Listed('xml_points', 'XML request surfaces', 'XML request surfaces', 25, lambda row: f'XML {cut(row, 200)}', path_of)

API = Listed('api_paths', 'API paths', 'API paths', 25, lambda row: f'API {cut(row, 200)}', str, query_names)

PAGES = Listed('pages', 'Pages the crawler visited (sample)', 'Pages the crawler visited', 150, lambda row: cut(row, 200), str, query_names)

FILES = Listed('files', 'Files the crawler noted', 'Files the crawler noted', 150, lambda row: cut(row, 200), str)

INPUTS = Listed('endpoints', 'Addresses and inputs the crawler saw', 'Addresses and inputs the crawler saw', 150, lambda row: cut(row, 300), str, query_names)


def route(address: str) -> Tuple[str, ...]:
    """
    The parts of an address's path, each that names a record made alike.
    """

    try:
        path = urlsplit(address).path

    except ValueError:
        path = address

    return tuple(ANY if part == PLACEHOLDER or looks_like_id(part) else part for part in path.split('/') if part)


def distance(place: str, wanted: str) -> Optional[int]:
    """
    How far a find is from an address: 0 on the address itself, 1 on
    another record of its route, 2 on the address right above or beneath
    it, None anywhere else. The front page is above everything, which
    makes it near to nothing.
    """

    there, here = route(place), route(wanted)

    if there == here:
        return 0 if urlsplit(place).path.strip('/') == urlsplit(wanted).path.strip('/') else 1

    short, long = sorted((there, here), key=len)

    return 2 if short and len(long) == len(short) + 1 and long[:len(short)] == short else None


def bullets(lines: Sequence[str]) -> str:
    return '\n'.join(f'- {line}' for line in lines)


def listed_here(kind: Listed, rows: Sequence[Any], address: str) -> str:
    """
    The finds about one address, the nearest first.
    """

    near = sorted(((far, index) for index, row in enumerate(rows) if (far := distance(kind.place(row), address)) is not None))
    lines = [kind.line(rows[index]) for _, index in near[:HERE]]

    if not lines:
        return f'- none for this address; the scan found {len(rows)} elsewhere' if rows else '- none'

    if len(near) > HERE:
        lines.append(f'and {len(near) - HERE} more for this address')

    return bullets(lines)


def listed_everywhere(kind: Listed, rows: Sequence[Any], most: int) -> str:
    """
    The finds of the whole scan. Records of one route that are alike in
    everything else are one line, so that a thousand articles do not push
    the rest of the site out of the brief.
    """

    groups: 'OrderedDict[Any, List[Any]]' = OrderedDict()

    for index, row in enumerate(rows):
        groups.setdefault((route(kind.place(row)), kind.alike(row)) if kind.alike is not None else index, []).append(row)

    shown = list(groups.values())
    lines = [kind.line(rows[0]) + (f' (and {len(rows) - 1} more like it)' if len(rows) > 1 else '') for rows in shown[:most]]

    if len(shown) > most:
        lines.append(f'and {len(shown) - most} more')

    return bullets(lines) or '- none'


def section(kind: Listed, rows: Sequence[Any], address: Optional[str] = None, most: Optional[int] = None) -> str:
    """
    One list with its heading, masked.

    Args:
        address: What the hypothesis is about; None for a brief on the
            whole scan.
        most: Lines at the most, for a brief on the whole scan.
    """

    if address is None:
        return f'{kind.everywhere}:\n{redact_text(listed_everywhere(kind, rows, most or kind.most))}'

    return f'{kind.here}:\n{redact_text(listed_here(kind, rows, address))}'
