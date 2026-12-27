"""
Server-side template injection analysis: the scanner's own check that a
parameter is placed into a template the server renders, needing no
signature.

A parameter is given an arithmetic expression in the syntaxes common
template engines use. When the answer carries the product the expression
computes, and the parameter's literal value did not, the server evaluated
the expression: the input reaches a template, which is frequently the road
to remote code execution. The factors are chosen so their product is not a
number a page shows by chance, and the raw response is read, so a
client-side framework that would only evaluate in a browser is not mistaken
for the server doing it.
"""

from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import quote

from app.core.scanners.reflection import probe_points


SENTINEL = 'PHANTOMSSTI'

LEFT = 1337
RIGHT = 1331
PRODUCT = str(LEFT * RIGHT)

EXPRESSIONS: Tuple[Tuple[str, str], ...] = (
    ('curly', f'{{{{{LEFT}*{RIGHT}}}}}'),
    ('dollar', f'${{{LEFT}*{RIGHT}}}'),
    ('hash', f'#{{{LEFT}*{RIGHT}}}'),
    ('erb', f'<%= {LEFT}*{RIGHT} %>'),
    ('dollar-curly', f'${{{{{LEFT}*{RIGHT}}}}}'),
    ('velocity', f'#set($p={LEFT}*{RIGHT})$p'),
)

LITERAL = f'{LEFT}*{RIGHT}'


def _fill(point: Dict[str, Any], value: str) -> Dict[str, Any]:
    encoded = quote(value, safe='')

    return {
        'url':  point['url'].replace(SENTINEL, encoded),
        'body': point['body'].replace(SENTINEL, encoded) if point.get('body') is not None else None,
    }


def plan(endpoints: Any, forms: Any, base_url: str, limit: int) -> List[Dict[str, Any]]:
    """
    One test per parameter the crawl found: a baseline with the expression
    as literal text, then the expression in each template syntax.

    Args:
        endpoints: Injection paths like `/hello?name={{payload}}`.
        forms: Form inventory entries `{method, path, inputs}`.
        base_url: Address the scan starts from, for host and scheme.
        limit: Most parameters to test.

    Returns:
        `{method, parameter, affected_url, requests}`, where requests is
        `{label: {url, body}}` for the literal baseline and each syntax.
    """

    points = probe_points(endpoints, forms, base_url, SENTINEL)[:limit]
    out: List[Dict[str, Any]] = []

    for point in points:
        requests = {'base': _fill(point, LITERAL)}
        requests.update({label: _fill(point, expression) for label, expression in EXPRESSIONS})

        out.append({
            'method':       point['method'],
            'parameter':    point['parameter'],
            'affected_url': point['url'].replace(SENTINEL, '').split('?', 1)[0],
            'requests':     requests,
        })

    return out


def verdict(baseline: Dict[str, Any], response: Dict[str, Any]) -> Optional[str]:
    """
    Whether a response shows the evaluated product the baseline did not,
    which means the parameter reaches a server-rendered template.

    Args:
        baseline: The response to the expression as literal text.
        response: The response to the expression in a template syntax.

    Returns:
        The product as evidence when it shows only in the answer, else None.
    """

    if response.get('status_code') in (0, None):
        return None

    if PRODUCT in str(response.get('body') or '') and PRODUCT not in str(baseline.get('body') or ''):
        return PRODUCT

    return None
