"""
XPath-injection analysis: the scanner's own inference that a parameter is
placed into an XPath query, needing no signature.

Two readings, both from how the application answers, mirroring the database
check:

- An error reading. A value that closes a quote draws an XPath error into
  the page that a balanced value does not. The error text names an XPath
  engine, so the finding rests on the application's own words.
- A boolean reading. `value' and '1'='1` comes back as the original and
  `value' and '1'='2` comes back changed, so the value is steering an XPath
  predicate's logic.

The payloads only ask the query to agree or disagree with itself; nothing is
read from the document. The comparison strips the injected text and changing
tokens first, so a mere echo is not taken for a real difference.
"""

import re

from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import quote_plus, urlsplit

from app.core.scanners.reflection import probe_points
from app.core.scanners.sqli import _clean, _similar, GAP, SAME


SENTINEL = 'PHANTOMXPATH'

ERRORS: Tuple[Tuple[re.Pattern, str], ...] = (
    (re.compile(r'simplexmlelement::xpath', re.I), 'libxml'),
    (re.compile(r'xmlxpath(?:eval|compopeval)?|xmlxpatheval:\s*evaluation failed', re.I), 'libxml'),
    (re.compile(r'warning:\s*\w+\(\):?.*xpath', re.I), 'libxml'),
    (re.compile(r'xpathexception|javax\.xml\.xpath', re.I), 'Java'),
    (re.compile(r'system\.xml\.xpath|ms\.internal\.xml', re.I), '.NET'),
    (re.compile(r'expression must evaluate to a node-set', re.I), 'XPath'),
    (re.compile(r'(?:unfinished|invalid)\s+(?:qualified name|predicate|expression)[^<]{0,40}xpath', re.I), 'XPath'),
)

SUFFIXES: Tuple[Tuple[str, str], ...] = (
    ('break', "'"),
    ('true', "' and '1'='1"),
    ('false', "' and '1'='2"),
)


def error_engine(body: str) -> Optional[str]:
    """The XPath engine an error in the body names, or None when none shows."""

    for pattern, engine in ERRORS:
        if pattern.search(body or ''):
            return engine

    return None


def _fill(point: Dict[str, Any], value: str) -> Dict[str, Any]:
    encoded = quote_plus(value)

    return {
        'url':  point['url'].replace(SENTINEL, encoded),
        'body': point['body'].replace(SENTINEL, encoded) if point.get('body') is not None else None,
    }


def plan(endpoints: Any, forms: Any, base_url: str, values: Dict[Tuple[str, str, str], str], limit: int, form_defaults: Any = None) -> List[Dict[str, Any]]:
    """
    One test per parameter the crawl found, built around the value the crawl
    saw so a string predicate is closed with its own value.

    Args:
        endpoints: Injection paths like `/search?genre={{payload}}`.
        forms: Form inventory entries `{method, path, inputs}`.
        base_url: Address the scan starts from, for host and scheme.
        values: `(method, path, parameter)` to the value the crawl saw.
        limit: Most parameters to test.
        form_defaults: `(method, path)` to a form's fixed control values.

    Returns:
        `{method, parameter, affected_url, value, requests}`, requests a
        `{label: {url, body}}` for the baseline and each probe.
    """

    points = probe_points(endpoints, forms, base_url, SENTINEL, form_defaults)[:limit]
    out: List[Dict[str, Any]] = []

    for point in points:
        value = values.get((point['method'], urlsplit(point['url']).path, point['parameter'])) or 'a'
        requests = {'base': _fill(point, value)}

        for label, add in SUFFIXES:
            requests[label] = _fill(point, f'{value}{add}')

        out.append({
            'method':       point['method'],
            'parameter':    point['parameter'],
            'affected_url': point['url'].replace(SENTINEL, quote_plus(value)).split('?', 1)[0],
            'value':        value,
            'requests':     requests,
        })

    return out


def verdict(baseline: Dict[str, Any], answers: Dict[str, Dict[str, Any]], value: str) -> Optional[Tuple[str, str]]:
    """
    Whether the answers show the parameter reaching an XPath query.

    Returns `('error', engine)` or `('boolean', meaning)`, else None.
    """

    base_body = str(baseline.get('body') or '')
    base_status = baseline.get('status_code')

    if error_engine(base_body):
        return None

    broke = answers.get('break')
    balanced = answers.get('true')

    if broke is not None and not broke.get('blocked'):
        engine = error_engine(str(broke.get('body') or ''))

        if engine and not error_engine(str((balanced or {}).get('body') or '')):
            return 'error', engine

    hit = answers.get('true')
    miss = answers.get('false')

    if hit is None or miss is None or hit.get('blocked') or miss.get('blocked'):
        return None

    if hit.get('status_code') != base_status or miss.get('status_code') != base_status:
        return None

    clean_base = _clean(base_body, value)
    clean_yes = _clean(str(hit.get('body') or ''), f"{value}' and '1'='1", "' and '1'='1", value)
    clean_no = _clean(str(miss.get('body') or ''), f"{value}' and '1'='2", "' and '1'='2", value)

    to_true = _similar(clean_base, clean_yes)
    to_false = _similar(clean_base, clean_no)

    if to_true >= SAME and to_true - to_false >= GAP and _similar(clean_yes, clean_no) < SAME:
        return 'boolean', 'the page comes back as the original when an XPath condition is always true and changes when it is always false, so the value steers the query'

    return None
