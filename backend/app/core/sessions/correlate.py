"""
Values a captured login carried from one answer to the next request.

A drafted recipe would otherwise repeat the state, CSRF token or
one-time code of the day it was captured. Each step is compared with the
answers before it, nearest first: an address one of them redirected to,
and form fields, query parameters, JSON fields and headers one of them
gave out, become extractions of that step and references in this one.
"""

import html
import json
import re

from dataclasses import dataclass
from typing import Any, Callable, Dict, Iterator, List, Optional, Sequence, Tuple
from urllib.parse import parse_qsl, quote, urlencode, urljoin, urlsplit

from app.core.sessions.login import PLACEHOLDER, header_value, safe_name


MIN_CHARS = 6

STANDARD_HEADERS = frozenset({'accept', 'accept-language', 'content-type', 'origin', 'referer', 'user-agent', 'upgrade-insecure-requests', 'cache-control', 'pragma', 'priority'})

INPUT = re.compile(r'<(?:input|meta)\b[^>]*>', re.IGNORECASE)

ATTRIBUTE = re.compile(r'([\w:-]+)\s*=\s*(?:"([^"]*)"|\'([^\']*)\'|([^\s"\'>]+))')


@dataclass(frozen=True)
class Answer:
    """
    What a captured request answered.
    """

    url:     str
    headers: Sequence[Tuple[str, str]]
    body:    str


def json_leaves(value: Any, path: str = '') -> Iterator[Tuple[str, str]]:
    """
    Every text and number of a JSON document with its dotted path.
    """

    if isinstance(value, dict):
        for key, item in value.items():
            if '.' not in key and key:
                yield from json_leaves(item, f'{path}.{key}' if path else key)

    elif isinstance(value, list):
        for index, item in enumerate(value):
            yield from json_leaves(item, f'{path}.{index}' if path else str(index))

    elif isinstance(value, (str, int)) and not isinstance(value, bool):
        yield path, str(value)


def field_rule(body: str, value: str) -> Optional[str]:
    """
    A regular expression that takes `value` out of a form field or meta
    tag by the field's name, None when no field holds it.
    """

    for tag in INPUT.finditer(body):
        found = {name.lower(): (double or single or bare) for name, double, single, bare in ATTRIBUTE.findall(tag.group(0))}
        name = found.get('name')
        key = 'value' if 'value' in found else 'content'

        if name and html.unescape(found.get(key, '')) == value:
            named = rf'\bname\s*=\s*["\']?{re.escape(name)}(?=["\'\s/>])'

            return rf'<(?:input|meta)\b(?=[^>]*{named})[^>]*?\b{key}\s*=\s*["\']?([^"\'\s>]+)'

    return None


def rule_for(answer: Answer, value: str) -> Optional[Dict[str, str]]:
    """
    How to take `value` out of an answer, None when it is not there.
    """

    for name, held in answer.headers:
        if held == value and name.lower() not in ('set-cookie', 'location'):
            return {'source': 'header', 'expr': name}

    if value not in html.unescape(answer.body):
        return None

    try:
        path = next((path for path, held in json_leaves(json.loads(answer.body)) if held == value), None)

        return {'source': 'json', 'expr': path} if path else None

    except ValueError:
        expr = field_rule(answer.body, value)

    if expr is None or len(expr) > 500:
        return None

    match = re.search(expr, answer.body)

    return {'source': 'regex', 'expr': expr} if match and html.unescape(match.group(1)) == value else None


def correlate(steps: List[Dict[str, Any]], answers: Sequence[Answer], urls: Sequence[str], taken: Sequence[str]) -> List[Dict[str, Any]]:
    """
    Drafted steps with the values earlier answers gave out taken from
    those answers.

    Args:
        steps: Drafts, in order.
        answers: What each captured request answered.
        urls: The address each captured request was sent to.
        taken: Names already used by the profile's secrets.
    """

    names = set(taken)
    known: Dict[Tuple[int, str, str], str] = {}

    def refer(index: int, rule: Dict[str, str], wanted: str) -> Optional[str]:
        key = (index, rule['source'], rule['expr'].lower())

        if key not in known:
            if len(steps[index]['extract']) >= 10:
                return None

            base = name = safe_name(wanted)[:60]
            number = 2

            while name in names:
                name, number = f'{base}_{number}', number + 1

            names.add(name)
            known[key] = name
            steps[index]['extract'].append({'name': name, **rule})

        return f'{{{{{known[key]}}}}}'

    def follow(position: int) -> Callable[[str, str], str]:
        def replace(wanted: str, value: str) -> str:
            if len(value) < MIN_CHARS or PLACEHOLDER.search(value):
                return value

            for index in range(position - 1, -1, -1):
                rule = rule_for(answers[index], value)

                if rule is not None:
                    return refer(index, rule, wanted) or value

            return value

        return replace

    for position, step in enumerate(steps):
        replace = follow(position)
        redirected = False

        for index in range(position - 1, -1, -1):
            location = header_value(answers[index].headers, 'location')

            if location and urljoin(answers[index].url, location) == urls[position]:
                parts = urlsplit(urls[position])
                reference = refer(index, {'source': 'header', 'expr': 'Location'}, 'redirect')

                if reference and (location == urls[position] or location.startswith('/') and not location.startswith('//')):
                    step['url'] = reference if location == urls[position] else f'{parts.scheme}://{parts.netloc}{reference}'
                    redirected = True

                break

        address, mark, query = step['url'].partition('?')

        if mark and not redirected:
            step['url'] = f'{address}?{replaced_pairs(query, replace)}'

        content_type = next((value.lower() for name, value in step['headers'] if name.lower() == 'content-type'), '')

        if step['body'] and 'x-www-form-urlencoded' in content_type:
            step['body'] = replaced_pairs(step['body'], replace)

        elif step['body'] and 'json' in content_type:
            try:
                document = json.loads(step['body'])

            except ValueError:
                document = None

            if isinstance(document, dict):
                changed = {key: replace(key, value) if isinstance(value, str) else value for key, value in document.items()}

                if changed != document:
                    step['body'] = json.dumps(changed)

        step['headers'] = [[name, value if name.lower() in STANDARD_HEADERS else replace(name, value)] for name, value in step['headers']]

    return steps


def replaced_pairs(text: str, replace: Callable[[str, str], str]) -> str:
    """
    URL-encoded pairs with their values replaced; the text itself when
    nothing changed.
    """

    pairs = parse_qsl(text, keep_blank_values=True)
    changed = [(key, replace(key, value)) for key, value in pairs]

    return text if changed == pairs else urlencode(changed, safe='{}', quote_via=quote)
