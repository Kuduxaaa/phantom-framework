"""
Reflected-input detection, the scanner's own (`docs/guides/scans.md`, the
reflected-input stage): a benign marker is placed in each parameter
the crawl found, and the answer is read to see whether it comes back into
the page unescaped. No signature is needed; the classification of what a
browser would do with the reflection is the one signatures already use
(`app.core.signatures.markup`).

The marker carries angle brackets and quotes but nothing that runs. It is
a canary that tests the application's output encoding, so a hit means the
application failed to encode a value, not that anything was executed.
"""

import json
import secrets

from itertools import zip_longest
from typing import Any, Dict, Iterable, List, Optional, Tuple
from urllib.parse import parse_qsl, quote, urlencode, urlsplit, urlunsplit

from app.core.signatures.markup import classify, reflections


PLACEHOLDER = '{{payload}}'

MAX_POINTS = 400

MAX_JSON_FIELDS = 15

JSON_HEADERS = {'Content-Type': 'application/json'}

TELLING = ('runs', 'markup')
"""
The outcomes worth a finding: the value came back as code or as markup.
"""


def marker() -> str:
    """
    A unique canary with the characters that an unescaped reflection would
    let through, and nothing that executes.
    """

    token = secrets.token_hex(6)

    return f'{token}"\'<x{token}>'


def defaults_map(rows: Any) -> Dict[tuple, Dict[str, str]]:
    """
    Form control defaults keyed by `(method, path)` for `probe_points`.
    """

    return {(str(row.get('method') or 'GET').upper(), str(row.get('path') or '')): row.get('defaults') or {} for row in rows or []}


def place(point: Dict[str, Any], mark: str, encoded: str) -> Dict[str, Any]:
    """
    The request of a probe point with a payload where its mark stands.

    Args:
        point: A point of `probe_points`, made with the mark as its probe.
        mark: The mark to replace.
        encoded: The payload, already encoded for a query or form value.

    Returns:
        `{url, body}`; body is None for a query probe.
    """

    return {
        'url':  point['url'].replace(mark, encoded),
        'body': point['body'].replace(mark, encoded) if point.get('body') is not None else None,
    }


def probe_points(endpoints: Iterable[str], forms: Iterable[Dict[str, Any]], base_url: str, probe: str, defaults: Optional[Dict[tuple, Dict[str, str]]] = None) -> List[Dict[str, Any]]:
    """
    One probe per parameter the crawl found: the request to send with the
    marker in that parameter, and the parameter's name. Query parameters
    come from the crawler's injection paths, body parameters from its GET
    and POST forms. Each parameter appears once.

    A form's other fields are sent with the value the page would send for
    them: a submit button's own value and a select's choice come from
    `defaults`, so a server that only acts on its submit button or a valid
    choice processes the request; the rest fall back to a filler.

    Args:
        endpoints: Injection paths like `/search?q={{payload}}`.
        forms: Form inventory entries `{method, path, inputs}`.
        base_url: Address the scan starts from, for the host and scheme.
        probe: The marker to place in the parameter under test.
        defaults: `(method, path)` to the fixed values of that form's
            controls, as the crawler saw them.

    Returns:
        `{method, url, body, parameter}`; body is None for a query probe.
    """

    root = urlsplit(base_url)
    defaults = defaults or {}
    queries: List[Dict[str, Any]] = []
    form_points: List[Dict[str, Any]] = []

    def make(bucket: List[Dict[str, Any]], method: str, path: str, body: Optional[str], name: str) -> None:
        if name:
            key = (method, path.split('?', 1)[0], 'body' if body is not None else 'query', name)
            bucket.append({'method': method, 'url': _absolute(root, path), 'body': body, 'parameter': name, '_key': key})

    for path in endpoints or []:
        parts = urlsplit(path.replace(PLACEHOLDER, 'PHANTOMMARK'))
        pairs = parse_qsl(parts.query, keep_blank_values=True)
        target = next((name for name, value in pairs if value == 'PHANTOMMARK'), None)

        if target is not None:
            query = urlencode([(name, probe if value == 'PHANTOMMARK' else value) for name, value in pairs])
            make(queries, 'GET', urlunsplit(('', '', parts.path, query, '')), None, target)

    for form in forms or []:
        fields = [str(name) for name in (form.get('inputs') or form.get('fields') or []) if name]
        method = str(form.get('method') or 'GET').upper()
        action = str(form.get('path') or form.get('action') or '/')
        fixed = defaults.get((method, action.split('?', 1)[0])) or {}

        for name in fields:
            body = urlencode([(field, probe if field == name else (fixed.get(field) or 'test')) for field in fields])

            if method == 'POST':
                make(form_points, 'POST', action, body, name)
            else:
                make(form_points, 'GET', f'{action.split("?", 1)[0]}?{body}', None, name)

    points: List[Dict[str, Any]] = []
    seen: set = set()

    for item in _interleave(queries, form_points):
        key = item.pop('_key')

        if len(points) >= MAX_POINTS:
            break

        if key not in seen:
            seen.add(key)
            points.append(item)

    return points


def _interleave(queries: List[Dict[str, Any]], forms: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """
    One query point, then one form point, and so on, so that a prefix (the
    engines test only the first `MAX_PARAMETERS`) always holds a fair share
    of form inputs and is never filled by query parameters alone.
    """

    out: List[Dict[str, Any]] = []

    for query, form in zip_longest(queries, forms):
        if query is not None:
            out.append(query)

        if form is not None:
            out.append(form)

    return out


def _absolute(root: Any, path: str) -> str:
    if path.startswith('http://') or path.startswith('https://'):
        return path

    parts = urlsplit(path)

    return urlunsplit((root.scheme or 'http', root.netloc, parts.path or '/', parts.query, ''))


def path_probe_points(points: Iterable[Dict[str, Any]], base_url: str, probe: str) -> List[Dict[str, Any]]:
    """
    One probe per path segment that looks like an identifier: the marker placed
    in the path, and a name for the segment.

    Args:
        points: Path segments `{method, template, parameter, value}`, the
            template a path with `{{payload}}` for the segment.
        base_url: Address the scan starts from, for host and scheme.
        probe: The marker to place in the segment.

    Returns:
        `{method, url, body, parameter, place}`; body is always None, and
        `place` is the address with the value the crawl saw, so one hole
        keeps one address from scan to scan.
    """

    root = urlsplit(base_url)
    out: List[Dict[str, Any]] = []

    for point in points or []:
        path = point['template'].replace(PLACEHOLDER, quote(probe, safe=''))
        url = urlunsplit((root.scheme or 'http', root.netloc, path, '', ''))
        seen = point['template'].replace(PLACEHOLDER, quote(str(point.get('value') or ''), safe=''))
        place = urlunsplit((root.scheme or 'http', root.netloc, seen, '', ''))
        out.append({'method': point.get('method', 'GET'), 'url': url, 'body': None, 'parameter': point['parameter'], 'place': place})

    return out


def json_probe_points(points: Iterable[Dict[str, Any]], base_url: str, probe: str) -> List[Dict[str, Any]]:
    """
    One probe per top-level field of a JSON request body seen in
    traffic: the same method and path, that field carrying the marker
    and the rest their observed values, so a page's JSON API is
    checked for reflected input the same way its forms and query
    parameters are.

    Args:
        points: JSON requests `{method, path, body}`, the body a flat object.
        base_url: Address the scan starts from, for host and scheme.
        probe: The marker to place in the field under test.

    Returns:
        `{method, url, body, parameter}`.
    """

    root = urlsplit(base_url)
    out: List[Dict[str, Any]] = []
    seen: set = set()

    for point in points or []:
        body = point.get('body')

        if not isinstance(body, dict):
            continue

        method = str(point.get('method') or 'POST').upper()
        path = str(point.get('path') or '/')
        names = [name for name, value in body.items() if isinstance(value, (str, int, float)) and not isinstance(value, bool)]

        for name in names[:MAX_JSON_FIELDS]:
            key = (method, path.split('?', 1)[0], name)

            if key in seen:
                continue

            seen.add(key)
            out.append({'method': method, 'url': _absolute(root, path), 'body': json.dumps({**body, name: probe}), 'parameter': name})

    return out


def cookie_probe_points(cookies: Iterable[Tuple[str, str]], url: str, probe: str) -> List[Dict[str, Any]]:
    """
    One probe per cookie the session currently carries: a request to
    `url` with that cookie's value replaced by the marker, the rest of
    the jar sent as the session has them. A name seen more than once
    (the jar can hold the same cookie for more than one path) is
    tested once.

    Args:
        cookies: `(name, value)` pairs the session currently carries.
        url: Address to probe at, normally the scan's own start page.
        probe: The marker to place in the cookie under test.

    Returns:
        `{method, url, body, parameter, cookie}`; `cookie` is the
        whole `Cookie` header text to send in place of the session's
        own, body is always None.
    """

    jar = [(name, value) for name, value in cookies if name and value]
    out: List[Dict[str, Any]] = []
    seen: set = set()

    for target, _value in jar:
        if target in seen:
            continue

        seen.add(target)
        header = '; '.join(f'{name}={probe if name == target else value}' for name, value in jar)
        out.append({'method': 'GET', 'url': url, 'body': None, 'parameter': f'cookie:{target}', 'cookie': header})

    return out


def _partial_breakout(probe: str, headers: Dict[str, str], body: str) -> Optional[Tuple[str, str]]:
    """
    Whether a dangerous part of the marker survived raw when the whole did
    not. The marker welds angle brackets and quotes into one token, so a
    filter that encodes one class but leaves the other defeats a match on
    the whole marker, yet the surviving class is still live: a raw `<x…>`
    is a tag, a raw quote breaks out of an attribute. Each part is read by
    the same context classifier, so a quote that lands in page text (where
    it is harmless) still comes back inert, not a finding.

    Args:
        probe: The marker that was sent.
        headers: Response headers.
        body: Response body.

    Returns:
        The telling outcome of the first part that survived as code or
        markup, else None.
    """

    cut = probe.find('<')

    if cut <= 0:
        return None

    token = probe.split('"', 1)[0]
    canaries = [probe[cut:], token + '"', token + "'"]

    for canary in canaries:
        result, meaning = classify(canary, headers, body)

        if result in TELLING:
            return result, meaning

    return None


def path_verdict(response: Dict[str, Any], probe: str) -> Optional[Tuple[str, str]]:
    """
    Whether a path segment reflected the marker as code or markup.
    """

    body = str(response.get('body') or '')
    headers = response.get('headers') or {}

    if probe in body:
        result, meaning = classify(probe, headers, body)

        if result in TELLING:
            return result, meaning

    return _partial_breakout(probe, headers, body)


def verdict(point: Dict[str, Any], response: Dict[str, Any], probe: str) -> Optional[Tuple[str, str]]:
    """
    Whether the probed parameter reflected the marker as code or markup,
    and the meaning, or None when it stayed encoded, inert or absent.

    Args:
        point: The probe point, for its parameter name.
        response: The answer `{url, headers, body}`.
        probe: The marker that was sent.
    """

    body = str(response.get('body') or '')
    headers = response.get('headers') or {}

    if probe in body:
        form = point['body'] if point.get('body') is not None else None
        sources = [response.get('url') or point['url']]

        if point['url'] not in sources:
            sources.append(point['url'])

        for source in sources:
            for item in reflections(source, form, headers, body):
                if item['parameter'] == point['parameter'] and item['result'] in TELLING:
                    return item['result'], item['meaning']

        return None

    return _partial_breakout(probe, headers, body)
