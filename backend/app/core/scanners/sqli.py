"""
Database-injection analysis: the scanner's own inference that a parameter
reaches a SQL query, needing no signature.

Two readings, both from how the application answers:

- An error reading. A value that closes a quote draws a database error
  into the page that a normal value does not. The error text names the
  engine, so the finding rests on the application's own words.
- A boolean reading. Two values that differ only in a condition that is
  always true against one that is always false make the page come back the
  same as the original for the true one and different for the false one.
  The parameter is steering the query's logic, which is injection even
  when no data and no error is shown.

The comparison removes the injected text, long digit runs and long opaque
tokens (a CSRF field, a nonce) first, so a mere echo of the value, or a
token that changes every request, is not taken for a real difference. Nothing is read or written from the database; the payloads
only ask it to agree or disagree with itself.
"""

import json
import re

from difflib import SequenceMatcher
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import quote, quote_plus, urlsplit, urlunsplit

from app.core.scanners.reflection import probe_points


JSON_HEADERS = {'Content-Type': 'application/json'}

MAX_JSON_FIELDS = 15


ERRORS: Tuple[Tuple[re.Pattern, str], ...] = (
    (re.compile(r'you have an error in your sql syntax', re.I), 'MySQL'),
    (re.compile(r'warning:\s*mysqli?_', re.I), 'MySQL'),
    (re.compile(r'valid mysql result|mysql_fetch', re.I), 'MySQL'),
    (re.compile(r'unclosed quotation mark after the character string', re.I), 'SQL Server'),
    (re.compile(r'microsoft ole db provider for sql server', re.I), 'SQL Server'),
    (re.compile(r'quoted string not properly terminated|ora-\d{5}', re.I), 'Oracle'),
    (re.compile(r'pg_query\(\)|pg::\w|syntax error at or near', re.I), 'PostgreSQL'),
    (re.compile(r'sqlite3?[._](operational|programming|database)error|sqlite_error\b|unrecognized token|unterminated quoted|near ".{1,40}": syntax error', re.I), 'SQLite'),
    (re.compile(r'sqlstate\[', re.I), 'SQL'),
)

_NOISE = re.compile(r'[0-9a-f]{6,}|\d{3,}|[A-Za-z0-9_\-+/=]{16,}')
SAME = 0.95
GAP = 0.05

SENTINEL = 'PHANTOMSQLI'

SUFFIXES: Tuple[Tuple[str, str], ...] = (
    ('break', "'"),
    ('true', "' AND '1'='1"),
    ('false', "' AND '1'='2"),
    ('ntrue', ' AND 1=1'),
    ('nfalse', ' AND 1=2'),
)

# Seconds a time-based payload is told to sleep. It is well above the
# confirmation floor in `timing.py` (CONFIRM_MIN/CONFIRM_MARGIN), so a real
# injection clears the margin while network jitter does not.
DELAY = 6

# Time-based (blind) probes: a payload that sleeps only if the value runs in
# the query, each paired with a control that asks the same engine to sleep
# for nothing. A delay that follows the sleeping payload but not the control
# is the parameter steering the query even when no error or page difference
# shows. Covers MySQL (string and numeric context), PostgreSQL and SQL
# Server. `add` is appended to the parameter's own value, as the suffixes are.
TIMINGS: Tuple[Tuple[str, str, str], ...] = (
    ('mysql',       f"' OR SLEEP({DELAY})-- -",                 "' OR SLEEP(0)-- -"),
    ('mysql-num',   f" OR SLEEP({DELAY})-- -",                  " OR SLEEP(0)-- -"),
    ('postgres',    f"' OR pg_sleep({DELAY})-- -",              "' OR pg_sleep(0)-- -"),
    ('sqlserver',   f"'; WAITFOR DELAY '0:0:{DELAY}'-- -",      "'; WAITFOR DELAY '0:0:0'-- -"),
    ('mysql-and',   f"' AND SLEEP({DELAY})-- -",                "' AND SLEEP(0)-- -"),
    ('mysql-andn',  f" AND SLEEP({DELAY})",                     " AND SLEEP(0)"),
    ('mysql-dq',    f'" AND SLEEP({DELAY})-- -',                '" AND SLEEP(0)-- -'),
    ('mysql-paren', f") AND SLEEP({DELAY})-- -",                ") AND SLEEP(0)-- -"),
    ('mysql-open',  f"' AND SLEEP({DELAY})='",                  "' AND SLEEP(0)='"),
    ('postgres-cat', f"'||pg_sleep({DELAY})--",                 "'||pg_sleep(0)--"),
)


def error_engine(body: str) -> Optional[str]:
    """
    The database an error in the body names, or None when none shows.
    """

    for pattern, engine in ERRORS:
        if pattern.search(body or ''):
            return engine

    return None


def probes(value: str) -> List[Dict[str, str]]:
    """
    The values that ask a parameter whether it reaches a query.

    Args:
        value: The parameter's normal value.

    Returns:
        A `break` value that closes a quote, then true and false pairs in
        string and numeric form; each carries the exact text it appends so
        the reader can strip it before comparing.
    """

    base = value or '1'

    return [
        {'label': 'break', 'add': "'", 'value': f"{base}'"},
        {'label': 'true', 'add': "' AND '1'='1", 'value': f"{base}' AND '1'='1"},
        {'label': 'false', 'add': "' AND '1'='2", 'value': f"{base}' AND '1'='2"},
        {'label': 'ntrue', 'add': ' AND 1=1', 'value': f'{base} AND 1=1'},
        {'label': 'nfalse', 'add': ' AND 1=2', 'value': f'{base} AND 1=2'},
    ]


def _fill(point: Dict[str, Any], value: str) -> Dict[str, Any]:
    encoded = quote_plus(value)

    return {
        'url':  point['url'].replace(SENTINEL, encoded),
        'body': point['body'].replace(SENTINEL, encoded) if point.get('body') is not None else None,
    }


def _path_url(base_url: str, template: str, value: str) -> str:
    root = urlsplit(base_url)
    path = template.replace(SENTINEL, quote(value, safe=''))

    return urlunsplit((root.scheme or 'http', root.netloc, path, '', ''))


def _json_url(base_url: str, path: str) -> str:
    root = urlsplit(base_url)
    split = urlsplit(path)

    return urlunsplit((root.scheme or 'http', root.netloc, split.path or path, split.query, ''))


def _json_fields(body: Dict[str, Any]) -> List[str]:
    return [name for name, value in body.items() if isinstance(value, (str, int, float)) and not isinstance(value, bool)]


def _json_body(body: Dict[str, Any], name: str, value: str) -> str:
    return json.dumps({**body, name: value})


def _cookie_header(jar: List[Tuple[str, str]], target: str, value: str) -> str:
    return '; '.join(f'{name}={value if name == target else current}' for name, current in jar)


def plan(
    endpoints: Any, forms: Any, base_url: str, values: Dict[Tuple[str, str, str], str], limit: int, path_points: Any = (), json_points: Any = (), form_defaults: Any = None, cookies: Any = (),
) -> List[Dict[str, Any]]:
    """
    One test per parameter the crawl found, each built around the value the
    crawl saw in that parameter.

    The parameter's own value is kept so a lookup or string parameter is
    tested as `value' AND '1'='1` against `value' AND '1'='2`, which a bare
    `1` would not reach. A parameter the crawl saw no value for falls back
    to `1`. Numeric path segments (the `42` in `/product/42`) are tested the
    same way, injected into the path. Each top-level field of a JSON request
    body seen in traffic is tested in its own body, the other fields left as
    observed, so the scanner reaches an application's JSON API, not only its
    query parameters and forms. Each cookie the session currently carries is
    tested too, the rest of the jar sent as it is, against the scan's base
    address.

    Args:
        endpoints: Injection paths like `/search?q={{payload}}`.
        forms: Form inventory entries `{method, path, inputs}`.
        base_url: Address the scan starts from, for host and scheme.
        values: `(method, path, parameter)` to the value the crawl saw.
        limit: Most parameters to test.
        path_points: Path segments `{method, template, parameter, value}`,
            the template a path with `{{payload}}` for the segment.
        json_points: JSON requests `{method, path, body}`, the body a flat
            object, from captured traffic.
        cookies: `(name, value)` pairs the session currently carries.

    Returns:
        `{method, parameter, affected_url, value, requests}`, where requests
        is `{label: {url, body, headers}}` for the baseline and each probe.
    """

    points = probe_points(endpoints, forms, base_url, SENTINEL, form_defaults)[:limit]
    out: List[Dict[str, Any]] = []

    for point in points:
        value = values.get((point['method'], urlsplit(point['url']).path, point['parameter'])) or '1'
        requests = {'base': _fill(point, value)}

        for label, add in SUFFIXES:
            requests[label] = _fill(point, f'{value}{add}')

        timing = [{'slow': _fill(point, f'{value}{slow}'), 'control': _fill(point, f'{value}{ctrl}')} for _label, slow, ctrl in TIMINGS]

        out.append({
            'method':       point['method'],
            'parameter':    point['parameter'],
            'affected_url': point['url'].replace(SENTINEL, quote_plus(value)).split('?', 1)[0],
            'value':        value,
            'requests':     requests,
            'timing':       timing,
        })

    for spot in list(path_points)[:max(0, limit - len(out))]:
        template = spot['template'].replace('{{payload}}', SENTINEL)
        value = spot.get('value') or '1'
        requests = {'base': {'url': _path_url(base_url, template, value), 'body': None}}

        for label, add in SUFFIXES:
            requests[label] = {'url': _path_url(base_url, template, f'{value}{add}'), 'body': None}

        timing = [{'slow': {'url': _path_url(base_url, template, f'{value}{slow}'), 'body': None}, 'control': {'url': _path_url(base_url, template, f'{value}{ctrl}'), 'body': None}} for _label, slow, ctrl in TIMINGS]

        out.append({
            'method':       spot.get('method', 'GET'),
            'parameter':    spot['parameter'],
            'affected_url': _path_url(base_url, template, value),
            'value':        value,
            'requests':     requests,
            'timing':       timing,
        })

    for point in list(json_points):
        body = point.get('body')

        if not isinstance(body, dict) or len(out) >= limit:
            continue

        method = str(point.get('method') or 'POST').upper()
        url = _json_url(base_url, str(point.get('path') or '/'))

        for name in _json_fields(body)[:MAX_JSON_FIELDS]:
            if len(out) >= limit:
                break

            value = str(body[name])
            requests = {'base': {'url': url, 'body': _json_body(body, name, value), 'headers': JSON_HEADERS}}

            for label, add in SUFFIXES:
                requests[label] = {'url': url, 'body': _json_body(body, name, f'{value}{add}'), 'headers': JSON_HEADERS}

            timing = [{'slow': {'url': url, 'body': _json_body(body, name, f'{value}{slow}'), 'headers': JSON_HEADERS}, 'control': {'url': url, 'body': _json_body(body, name, f'{value}{ctrl}'), 'headers': JSON_HEADERS}} for _label, slow, ctrl in TIMINGS]

            out.append({
                'method':       method,
                'parameter':    name,
                'affected_url': url,
                'value':        value,
                'requests':     requests,
                'timing':       timing,
            })

    jar = [(name, value) for name, value in cookies if name and value]
    seen: set = set()

    for target, value in jar:
        if target in seen or len(out) >= limit:
            continue

        seen.add(target)
        requests = {'base': {'url': base_url, 'body': None, 'headers': {'Cookie': _cookie_header(jar, target, value)}}}

        for label, add in SUFFIXES:
            requests[label] = {'url': base_url, 'body': None, 'headers': {'Cookie': _cookie_header(jar, target, f'{value}{add}')}}

        timing = [
            {'slow': {'url': base_url, 'body': None, 'headers': {'Cookie': _cookie_header(jar, target, f'{value}{slow}')}}, 'control': {'url': base_url, 'body': None, 'headers': {'Cookie': _cookie_header(jar, target, f'{value}{ctrl}')}}}
            for _label, slow, ctrl in TIMINGS
        ]

        out.append({
            'method':       'GET',
            'parameter':    f'cookie:{target}',
            'affected_url': base_url,
            'value':        value,
            'requests':     requests,
            'timing':       timing,
        })

    return out


def _clean(body: str, *drop: str) -> str:
    text = str(body or '')

    for piece in drop:
        if piece:
            text = text.replace(piece, '')

    return _NOISE.sub('', text)[:20000]


def _similar(a: str, b: str) -> float:
    return SequenceMatcher(None, a, b).ratio()


def verdict(baseline: Dict[str, Any], answers: Dict[str, Dict[str, Any]], value: str) -> Optional[Tuple[str, str]]:
    """
    Whether the answers show the parameter reaching a SQL query.

    Args:
        baseline: The response to the parameter's normal value.
        answers: Each probe's response, by label.
        value: The parameter's normal value, to strip from bodies.

    Returns:
        `('error', engine)` or `('boolean', meaning)` when one reading is
        met, else None.
    """

    base_status = baseline.get('status_code')
    base_body = str(baseline.get('body') or '')

    if error_engine(base_body):
        return None

    broke = answers.get('break')
    balanced = answers.get('true')

    if broke is not None and not broke.get('blocked'):
        engine = error_engine(str(broke.get('body') or ''))

        if engine and not error_engine(str((balanced or {}).get('body') or '')):
            return 'error', engine

    for yes, no, add_yes, add_no in (('true', 'false', "' AND '1'='1", "' AND '1'='2"), ('ntrue', 'nfalse', ' AND 1=1', ' AND 1=2')):
        hit = answers.get(yes)
        miss = answers.get(no)

        if hit is None or miss is None or hit.get('blocked') or miss.get('blocked'):
            continue

        if hit.get('status_code') != base_status or miss.get('status_code') != base_status:
            continue

        clean_base = _clean(base_body, value)
        clean_yes = _clean(str(hit.get('body') or ''), f'{value}{add_yes}', add_yes, value)
        clean_no = _clean(str(miss.get('body') or ''), f'{value}{add_no}', add_no, value)

        to_true = _similar(clean_base, clean_yes)
        to_false = _similar(clean_base, clean_no)

        if to_true >= SAME and to_true - to_false >= GAP and _similar(clean_yes, clean_no) < SAME:
            return 'boolean', 'the page comes back as the original when a condition is always true and changes when it is always false, so the value steers the query'

    return None
