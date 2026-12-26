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

The comparison removes the injected text and long digit runs first, so a
mere echo of the value, or a changing token, is not taken for a real
difference. Nothing is read or written from the database; the payloads
only ask it to agree or disagree with itself.
"""

import re

from difflib import SequenceMatcher
from typing import Any, Dict, List, Optional, Tuple


ERRORS: Tuple[Tuple[re.Pattern, str], ...] = (
    (re.compile(r'you have an error in your sql syntax', re.I), 'MySQL'),
    (re.compile(r'warning:\s*mysqli?_', re.I), 'MySQL'),
    (re.compile(r'valid mysql result|mysql_fetch', re.I), 'MySQL'),
    (re.compile(r'unclosed quotation mark after the character string', re.I), 'SQL Server'),
    (re.compile(r'microsoft ole db provider for sql server', re.I), 'SQL Server'),
    (re.compile(r'quoted string not properly terminated|ora-\d{5}', re.I), 'Oracle'),
    (re.compile(r'pg_query\(\)|pg::\w|syntax error at or near', re.I), 'PostgreSQL'),
    (re.compile(r'sqlite3?[._](operational|programming|database)error|unrecognized token|unterminated quoted', re.I), 'SQLite'),
    (re.compile(r'sqlstate\[', re.I), 'SQL'),
)

_NOISE = re.compile(r'[0-9a-f]{6,}|\d{3,}')
SAME = 0.95
GAP = 0.05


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

    if broke is not None and not broke.get('blocked') and error_engine(str(broke.get('body') or '')):
        return 'error', error_engine(str(broke.get('body') or ''))

    for yes, no, add_yes, add_no in (('true', 'false', "' AND '1'='1", "' AND '1'='2"), ('ntrue', 'nfalse', ' AND 1=1', ' AND 1=2')):
        hit = answers.get(yes)
        miss = answers.get(no)

        if hit is None or miss is None or hit.get('blocked') or miss.get('blocked'):
            continue

        if hit.get('status_code') != base_status or miss.get('status_code') != base_status:
            continue

        clean_base = _clean(base_body)
        clean_yes = _clean(str(hit.get('body') or ''), f'{value}{add_yes}', add_yes)
        clean_no = _clean(str(miss.get('body') or ''), f'{value}{add_no}', add_no)

        to_true = _similar(clean_base, clean_yes)
        to_false = _similar(clean_base, clean_no)

        if to_true >= SAME and to_true - to_false >= GAP and _similar(clean_yes, clean_no) < SAME:
            return 'boolean', 'the page comes back as the original when a condition is always true and changes when it is always false, so the value steers the query'

    return None
