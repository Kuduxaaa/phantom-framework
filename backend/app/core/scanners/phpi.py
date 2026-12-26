"""
PHP code-injection analysis: the scanner's own inference that a parameter is
evaluated as PHP, needing no signature.

A parameter is given an arithmetic expression written as PHP, in the shapes
input lands in: on its own, inside `print(...)`, and breaking out of a
single- or double-quoted string. When the answer carries the product the
expression computes, and the literal text did not, the server evaluated the
input as code. The factors are chosen so their product is not a number a
page shows by chance, and only arithmetic is sent, so a hit proves the input
is executed, not that anything was run against the host.
"""

from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import quote

from app.core.scanners.reflection import probe_points


SENTINEL = 'PHANTOMPHP'

LEFT = 31337
RIGHT = 1337
PRODUCT = str(LEFT * RIGHT)

# A neutral value that carries no multiplication, so the baseline cannot
# evaluate to the product even on a page that computes arithmetic. The probe
# values below do multiply, so the product shows only when code runs.
BASELINE = f'phantom{LEFT}x{RIGHT}'

EXPRESSIONS: Tuple[Tuple[str, str], ...] = (
    ('bare', f'{LEFT}*{RIGHT}'),
    ('print', f'print({LEFT}*{RIGHT});'),
    ('double', f'".({LEFT}*{RIGHT})."'),
    ('single', f"'.({LEFT}*{RIGHT}).'"),
    ('statement', f';print({LEFT}*{RIGHT});#'),
    ('concat', f'{{${{@print({LEFT}*{RIGHT})}}}}'),
)


def _fill(point: Dict[str, Any], value: str) -> Dict[str, Any]:
    encoded = quote(value, safe='')

    return {
        'url':  point['url'].replace(SENTINEL, encoded),
        'body': point['body'].replace(SENTINEL, encoded) if point.get('body') is not None else None,
    }


def plan(endpoints: Any, forms: Any, base_url: str, limit: int, form_defaults: Any = None) -> List[Dict[str, Any]]:
    """
    One test per parameter the crawl found: a baseline with the expression as
    literal text, then the expression in each PHP shape.

    Args:
        endpoints: Injection paths like `/page?message={{payload}}`.
        forms: Form inventory entries `{method, path, inputs}`.
        base_url: Address the scan starts from, for host and scheme.
        limit: Most parameters to test.
        form_defaults: `(method, path)` to a form's fixed control values.

    Returns:
        `{method, parameter, affected_url, requests}`, requests a
        `{label: {url, body}}` for the literal baseline and each shape.
    """

    points = probe_points(endpoints, forms, base_url, SENTINEL, form_defaults)[:limit]
    out: List[Dict[str, Any]] = []

    for point in points:
        requests = {'base': _fill(point, BASELINE)}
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
    which means the parameter is evaluated as PHP.

    Args:
        baseline: The response to the expression as literal text.
        response: The response to the expression written as PHP.

    Returns:
        The product as evidence when it shows only in the answer, else None.
    """

    if response.get('status_code') in (0, None):
        return None

    if PRODUCT in str(response.get('body') or '') and PRODUCT not in str(baseline.get('body') or ''):
        return PRODUCT

    return None
