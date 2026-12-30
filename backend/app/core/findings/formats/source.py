"""
A project's source code as a zip (`docs/guides/findings.md`, "Source
code"): credentials left in its files, request data that reaches a
dangerous call in its Python (`pyflow.py`), PHP (`phpflow.py`),
JavaScript (`jsflow.py`) and Java (`javaflow.py`) code, the packages
its lock files pin or its bills of materials name, and the Flask/FastAPI
or Express routes its Python or JavaScript defines (`routes.py`) — not a
finding by itself, read so `app/services/finding_transfer.py` can compare
it against what a scan has actually reached.

The archive is read in memory, entry by entry and within limits; nothing
is written to disk or run. A found credential is kept only as a hint of
its first and last characters. One in a test is reported as info, since
tests are full of made-up ones. Folders that hold other people's or built
code are left out, and every file that could not be checked is counted.
"""

import hashlib
import io
import math
import re
import zipfile
import zlib

from collections import Counter
from dataclasses import dataclass, field
from pathlib import PurePosixPath
from typing import Any, Callable, Dict, Iterator, List, Optional, Set, Tuple

from app.core.findings.formats.lockfiles import Package, packages_of
from app.core.findings.formats.sbom import packages_of_sbom
from app.core.findings.formats.javaflow import java_flows
from app.core.findings.formats.jsflow import js_flows
from app.core.findings.formats.phpflow import php_flows
from app.core.findings.formats.pyflow import Kind, python_flows
from app.core.findings.formats.routes import js_functions, js_routes, python_functions, python_routes, served_by
from app.core.redaction import redact_text
from app.core.redaction.patterns import FORMATS


MAX_FILES = 50_000

MAX_TEXT = 2 * 1_048_576

MAX_LOCK = 20 * 1_048_576

MAX_TOTAL = 400 * 1_048_576

LEFT_OUT = {'node_modules', '.git', 'vendor', 'dist', 'build', '.venv', 'venv', '__pycache__', 'bower_components', 'target'}

LOCKS = re.compile(r'(^|/)(package-lock\.json|npm-shrinkwrap\.json|composer\.lock|poetry\.lock|uv\.lock|cargo\.lock|requirements[^/]*\.txt)$', re.I)

SBOMS = re.compile(r'(^|/)(bom\.json|sbom\.json|[\w.-]+\.cdx\.json|[\w.-]+\.spdx\.json)$', re.I)

TESTS = re.compile(r'(^|/)(tests?|__tests__|specs?|fixtures|testdata|mocks?|__mocks__)/|(^|/)test_[^/]*$|[._-](test|spec)\.[^/]*$', re.I)

BUILT = re.compile(r'\.(?:min|bundle|chunk)\.[cm]?jsx?$|[.-][0-9a-f]{8,}\.[cm]?jsx?$', re.I)
"""
Built or minified JavaScript, not the source: left out of flow analysis so
only hand-written code is checked.
"""

ASSIGNED = re.compile(r'''(?i)["']?\b([a-z0-9_.-]*(?:password|passwd|secret|api_?key|access_?key|private_?key|auth_?token|access_?token))["']?\s*(?::=|=>|[:=])\s*(["'])([^"'\s]{12,200})\2''')

NOT_A_SECRET = re.compile(r'(?i)example|sample|dummy|placeholder|changeme|your[-_]|xxxx|test|fake|\*\*\*|\.\.\.|[<>{}$%()\[\]]|^https?:|^[a-z_]+([./:-][a-z_]+)*$')

MIN_ENTROPY = 3.5

FLOWS: Dict[str, Tuple[str, Callable[[str], List[Dict[str, Any]]]]] = {
    '.py':    ('Python', python_flows),
    '.php':   ('PHP', php_flows),
    '.phtml': ('PHP', php_flows),
    '.inc':   ('PHP', php_flows),
    '.js':    ('JavaScript', js_flows),
    '.jsx':   ('JavaScript', js_flows),
    '.mjs':   ('JavaScript', js_flows),
    '.cjs':   ('JavaScript', js_flows),
    '.ts':    ('JavaScript', js_flows),
    '.tsx':   ('JavaScript', js_flows),
    '.java':  ('Java', java_flows),
}

SEVERITY = {'private key': 'high', 'JWT': 'low', 'Google key': 'low'}

HARDCODED_CWE = 'CWE-798'


@dataclass
class Source:
    """
    What the archive holds: finding rows, packages, the Python web
    routes it defines, and what was checked.
    """

    rows:      List[Dict[str, Any]] = field(default_factory=list)
    packages:  Set[Package] = field(default_factory=set)
    routes:    List[Dict[str, Any]] = field(default_factory=list)
    checked:   int = 0
    skipped:   int = 0
    locks:     int = 0
    sboms:     int = 0
    analysed:  Counter = field(default_factory=Counter)
    unparsed:  Counter = field(default_factory=Counter)
    unread:    List[str] = field(default_factory=list)


def entropy(text: str) -> float:
    return -sum(count / len(text) * math.log2(count / len(text)) for count in Counter(text).values())


def hint(secret: str) -> str:
    """
    Enough of a credential to recognise it, never to use it.
    """

    if secret.startswith('-----'):
        return f'PEM block {hashlib.sha256(secret.encode()).hexdigest()[:8]}'

    if len(secret) < 20:
        return f'{secret[:2]}… ({len(secret)} characters)'

    return f'{secret[:4]}…{secret[-2:]} ({len(secret)} characters)'


def secrets_in(text: str) -> Iterator[Tuple[str, str, int]]:
    """
    Kind, value and offset of each credential: the known formats, and
    literals that look random assigned to a name that says so.
    """

    taken: List[Tuple[int, int]] = []

    for token in FORMATS:
        for match in token.pattern.finditer(text):
            if 'EXAMPLE' not in match.group(0):
                taken.append(match.span())
                yield token.kind, match.group(0), match.start()

    for match in ASSIGNED.finditer(text):
        value = match.group(3)
        start = match.start(3)

        if any(begin < match.end(3) and start < end for begin, end in taken) or NOT_A_SECRET.search(value):
            continue

        if entropy(value) >= MIN_ENTROPY and re.search(r'\d', value) and re.search(r'[A-Za-z]', value):
            yield 'value', value, start


def at_commit(commit: Optional[str]) -> str:
    """
    A trailing sentence naming the commit the code was read at, or
    nothing when the archive did not come from one ref of a Git
    repository (an uploaded zip has no such thing to cite).
    """

    return f' The checked code was at commit `{commit}`.' if commit else ''


def secret_rows(path: str, text: str, commit: Optional[str] = None) -> List[Dict[str, Any]]:
    """
    One row for each distinct credential of a file, with every line it is
    on; `line` is the first.
    """

    found: Dict[Tuple[str, str], List[int]] = {}
    in_test = TESTS.search(path) is not None

    for kind, value, start in secrets_in(text):
        found.setdefault((kind, value), []).append(text.count('\n', 0, start) + 1)

    return [{
        'title':              'Secret in source code' if kind == 'value' else f'Secret in source code: {kind}',
        'severity':           'info' if in_test else SEVERITY.get(kind, 'medium' if kind == 'value' else 'high'),
        'affected_url':       path,
        'affected_parameter': hint(value),
        'cwe_id':             HARDCODED_CWE,
        'description':        f'`{path}` holds a credential on line {", ".join(map(str, lines[:20]))}. Everyone who can read the code or its history can use it. Whether it still works was not checked.' + at_commit(commit),
        'remediation':        'Revoke the credential and issue a new one, then read it from the environment or a secret store. Deleting the line is not enough: it stays in the repository history.',
        'confidence':         'tentative',
        'code':               True,
        'file':               path,
        'line':               lines[0],
        'commit':             commit,
    } for (kind, value), lines in found.items()]


def flow_rows(path: str, text: str, flows: Callable[[str], List[Dict[str, Any]]], commit: Optional[str] = None) -> List[Dict[str, Any]]:
    """
    One row for each kind of weakness in each function of a file; `line`
    is the first call that receives the value.

    Raises:
        ValueError: The file cannot be parsed.
    """

    lines = text.split('\n')
    found: Dict[Tuple[Kind, str], List[Dict[str, Any]]] = {}

    for item in flows(text):
        found.setdefault((item['kind'], item['function']), []).append(item)

    return [{
        'title':              kind.title,
        'severity':           kind.severity,
        'affected_url':       path,
        'affected_parameter': function,
        'cwe_id':             kind.cwe,
        'description':        f'In `{path}`, `{function}` passes request data to a call that must not receive it as is:\n\n' + '\n'.join(f'- line {item["line"]}: `{item["call"]}` receives the value read on line {item["source"]}' for item in items[:20]) + '\n\nThis was read from the code, not tried on the running application.' + at_commit(commit),
        'poc':                redact_text('\n'.join(f'{number}: {lines[number - 1].strip()[:300]}' for number in sorted({line for item in items[:20] for line in (item['source'], item['line'])}))),
        'remediation':        kind.remediation,
        'confidence':         'tentative',
        'code':               True,
        'file':               path,
        'line':               min(item['line'] for item in items),
        'commit':             commit,
    } for (kind, function), items in found.items()]


ROUTES: Dict[str, Tuple[Callable[[str, str], List[Dict[str, Any]]], Callable[[str], Set[str]]]] = {
    'Python':     (python_routes, python_functions),
    'JavaScript': (js_routes, js_functions),
}
"""
How the routes of a language are read, and the functions of a file.
"""


def routes_of(path: str, text: str, language: str, rows: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """
    The routes a file defines, each also noted on the rows of the
    function that serves it.

    Raises:
        ValueError: The file cannot be parsed.
    """

    if language not in ROUTES:
        return []

    read, functions = ROUTES[language]
    routes = read(text, path)

    if routes and rows:
        own = functions(text)

        for row in rows:
            row['routes'] = served_by(row['affected_parameter'], routes, own)

    return routes


def read_entry(archive: zipfile.ZipFile, entry: zipfile.ZipInfo, limit: int) -> bytes:
    """
    An entry's bytes, never more than `limit` whatever its header says.

    Raises:
        ValueError: It is larger, encrypted or damaged.
    """

    try:
        with archive.open(entry) as source:
            data = source.read(limit + 1)
    except (RuntimeError, NotImplementedError, EOFError, OSError, zlib.error, zipfile.BadZipFile) as error:
        raise ValueError('unreadable') from error

    if len(data) > limit:
        raise ValueError('too large')

    return data


def read_source(data: bytes, commit: Optional[str] = None) -> Source:
    """
    Check a project archive. `commit` names the exact commit it was read
    at, when it came from one ref of a Git repository rather than an
    uploaded zip, so a finding from the code can cite it alongside its
    file and line.

    Raises:
        ValueError: Not a zip, too many or too large files, or nothing
            in it could be checked.
    """

    try:
        archive = zipfile.ZipFile(io.BytesIO(data))
    except (zipfile.BadZipFile, ValueError, OSError) as error:
        raise ValueError('the file is not a zip archive') from error

    found = Source()
    total = 0

    with archive:
        entries = [entry for entry in archive.infolist() if not entry.is_dir()]

        if len(entries) > MAX_FILES:
            raise ValueError(f'the archive has more than {MAX_FILES:,} files')

        for entry in entries:
            path = entry.filename.replace('\\', '/').lstrip('/')

            if LEFT_OUT & set(path.lower().split('/')[:-1]):
                continue

            lock = LOCKS.search(path) is not None
            sbom = not lock and SBOMS.search(path) is not None

            try:
                content = read_entry(archive, entry, MAX_LOCK if (lock or sbom) else MAX_TEXT)
            except ValueError:
                found.skipped += 1

                if lock or sbom:
                    found.unread.append(path)

                continue

            total += len(content)

            if total > MAX_TOTAL:
                raise ValueError('the archive unpacks to too much data; leave out what is not source code')

            if b'\0' in content[:8000]:
                continue

            text = content.decode('utf-8', 'replace')
            found.checked += 1

            if lock:
                try:
                    found.packages.update(packages_of(text))
                    found.locks += 1
                except (ValueError, TypeError, AttributeError, KeyError, RecursionError):
                    found.unread.append(path)
            elif sbom:
                try:
                    found.packages.update(packages_of_sbom(text))
                    found.sboms += 1
                except (ValueError, TypeError, AttributeError, KeyError, RecursionError):
                    found.unread.append(path)
            else:
                found.rows.extend(secret_rows(path[:1000], text, commit))

                language, flows = FLOWS.get(PurePosixPath(path.lower()).suffix, ('', None))

                if flows is not None and not TESTS.search(path) and not BUILT.search(path):
                    try:
                        rows = flow_rows(path[:1000], text, flows, commit)
                        found.rows.extend(rows)
                        found.analysed[language] += 1
                        found.routes.extend(routes_of(path[:1000], text, language, rows))
                    except ValueError:
                        found.unparsed[language] += 1

    if not found.checked:
        raise ValueError('no source files could be read in the archive')

    return found
