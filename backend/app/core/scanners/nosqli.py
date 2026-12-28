"""
NoSQL-injection analysis: the scanner's own inference that a JSON
request body field reaches a MongoDB-style query, needing no
signature.

The classic hole replaces a field's own value with a query operator
instead of data: `{"$ne": null}` asks "not equal to nothing", true
for almost any value the field could hold, while `{"$eq": value
nothing has}` asks for an exact match nothing gives. A field that
steers a filter this way answers the two operators differently from
each other and the first the same as the field's own value, the same
inference `sqli.py` makes for SQL, in JSON's own shape rather than
SQL's.

An error reading is also tried: an invalid `$regex` (an unbalanced
parenthesis) asks a driver that passes the value straight into a
regex operator to compile nonsense, which a database or ORM able to
say so names in its own words.

This covers only a JSON body field's own value; query-string and
form-field NoSQL injection, which needs an application's own
array/bracket parameter convention rather than a JSON body's own
shape, is not covered here.
"""

import json
import re

from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlsplit

from app.core.scanners.reflection import _absolute
from app.core.scanners.sqli import GAP, SAME, _clean, _similar


JSON_HEADERS = {'Content-Type': 'application/json'}

MAX_FIELDS = 15

NO_SUCH_VALUE = '__phantom_nosqli_no_such_value__'

ERROR_OPERATOR = {'$regex': '(', '$options': 'i'}

TRUE_OPERATOR = {'$ne': None}

FALSE_OPERATOR = {'$eq': NO_SUCH_VALUE}

ERRORS: Tuple[Tuple[re.Pattern, str], ...] = (
    (re.compile(r'mongo(?:db|server|network)?error', re.I), 'MongoDB'),
    (re.compile(r'mongoose.*cast\s+to\s+\w+\s+failed', re.I), 'Mongoose'),
    (re.compile(r'bsontypeerror|bson\.errors\.\w*error', re.I), 'MongoDB'),
    (re.compile(r'invalid regular expression|regular expression is invalid', re.I), 'MongoDB'),
    (re.compile(r'operator \$\w+ is not allowed|\$where.{0,20}not (?:allowed|supported)', re.I), 'MongoDB'),
    (re.compile(r'e11000 duplicate key', re.I), 'MongoDB'),
)


def error_engine(body: str) -> Optional[str]:
    """
    The database an error in the body names, or None when none shows.
    """

    for pattern, engine in ERRORS:
        if pattern.search(body or ''):
            return engine

    return None


def _fields(body: Dict[str, Any]) -> List[str]:
    return [name for name, value in body.items() if isinstance(value, (str, int, float)) and not isinstance(value, bool)]


def plan(json_points: Any, base_url: str, limit: int) -> List[Dict[str, Any]]:
    """
    One test per top-level field of a JSON request body seen in
    traffic, each replacing the field's own value with a query
    operator rather than appending to it.

    Args:
        json_points: JSON requests `{method, path, body}`, the body a
            flat object, from captured traffic.
        base_url: Address the scan starts from, for host and scheme.
        limit: Most fields to test.

    Returns:
        `{method, parameter, affected_url, value, requests}`, requests
        a `{label: {url, body, headers}}` for the baseline and each probe.
    """

    root = urlsplit(base_url)
    out: List[Dict[str, Any]] = []

    for point in list(json_points):
        body = point.get('body')

        if not isinstance(body, dict) or len(out) >= limit:
            continue

        method = str(point.get('method') or 'POST').upper()
        url = _absolute(root, str(point.get('path') or '/'))

        for name in _fields(body)[:MAX_FIELDS]:
            if len(out) >= limit:
                break

            value = body[name]

            def request(operator: Any = None) -> Dict[str, Any]:
                filled = body if operator is None else {**body, name: operator}

                return {'url': url, 'body': json.dumps(filled), 'headers': JSON_HEADERS}

            out.append({
                'method':       method,
                'parameter':    name,
                'affected_url': url,
                'value':        str(value),
                'requests': {
                    'base':  request(),
                    'true':  request(TRUE_OPERATOR),
                    'false': request(FALSE_OPERATOR),
                    'error': request(ERROR_OPERATOR),
                },
            })

    return out


def verdict(baseline: Dict[str, Any], answers: Dict[str, Dict[str, Any]], value: str) -> Optional[Tuple[str, str]]:
    """
    Whether the answers show the field reaching a MongoDB-style query.

    Args:
        baseline: The response to the field's own value.
        answers: Each probe's response, by label (`true`, `false`, `error`).
        value: The field's own value, to strip from bodies.

    Returns:
        `('error', engine)` or `('boolean', meaning)` when one reading is
        met, else None.
    """

    base_status = baseline.get('status_code')
    base_body = str(baseline.get('body') or '')

    if error_engine(base_body):
        return None

    failed = answers.get('error')

    if failed is not None and not failed.get('blocked'):
        engine = error_engine(str(failed.get('body') or ''))

        if engine:
            return 'error', engine

    hit = answers.get('true')
    miss = answers.get('false')

    if hit is None or miss is None or hit.get('blocked') or miss.get('blocked'):
        return None

    if hit.get('status_code') != base_status or miss.get('status_code') != base_status:
        return None

    clean_base = _clean(base_body, value)
    clean_hit = _clean(str(hit.get('body') or ''), value)
    clean_miss = _clean(str(miss.get('body') or ''), value)

    to_true = _similar(clean_base, clean_hit)
    to_false = _similar(clean_base, clean_miss)

    if to_true >= SAME and to_true - to_false >= GAP and _similar(clean_hit, clean_miss) < SAME:
        return 'boolean', "an operator built to match almost any value answers the same as the field's own value, while one built to match a value nothing has answers differently, so the field steers a MongoDB-style filter rather than being compared as plain data"

    return None
