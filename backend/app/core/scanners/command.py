"""
Command-injection analysis: the scanner's own time-based inference that a
parameter reaches an operating-system command, needing no signature.

A command's output is rarely reflected cleanly, so the reliable blind signal
is time. A payload that tells the shell to pause runs only if the value
reaches a command, and a matching zero-delay control runs the same operators
without pausing. A delay is trusted only when it follows the pausing payload,
not the control, and holds on a second request (see `timing.reproduced`), so
a slow site or a one-off jitter is not a finding.
"""

from typing import Any, Dict, List, Tuple
from urllib.parse import quote_plus, urlsplit

from app.core.scanners.reflection import probe_points

SENTINEL = 'PHANTOMCMDI'

# Seconds a payload is told to pause, comfortably above the confirmation
# floor in timing.py so a real injection clears the margin and jitter does
# not.
DELAY = 6

# Time-based probes appended to the parameter's own value. Each pauses the
# shell only if the value runs in a command, paired with a zero-delay control
# that runs the same operators without pausing, so a delay is pinned to the
# pause and not to the operator or the parameter. The set covers an unquoted
# context (`;`, `|`, a newline), a context inside double quotes (`$( )` and
# backticks, which the shell still expands there) and Windows (`ping -n`,
# which pauses about one second per count).
PAYLOADS: Tuple[Tuple[str, str, str], ...] = (
    ('semicolon', f'; sleep {DELAY}',                 '; sleep 0'),
    ('pipe',      f'| sleep {DELAY}',                 '| sleep 0'),
    ('newline',   f'\nsleep {DELAY}\n',               '\nsleep 0\n'),
    ('subshell',  f'$(sleep {DELAY})',                '$(sleep 0)'),
    ('backtick',  f'`sleep {DELAY}`',                 '`sleep 0`'),
    ('windows',   f'& ping -n {DELAY + 1} 127.0.0.1', '& ping -n 1 127.0.0.1'),
)


def _fill(point: Dict[str, Any], value: str) -> Dict[str, Any]:
    encoded = quote_plus(value)

    return {
        'url':  point['url'].replace(SENTINEL, encoded),
        'body': point['body'].replace(SENTINEL, encoded) if point.get('body') is not None else None,
    }


def plan(endpoints: Any, forms: Any, base_url: str, values: Dict[Tuple[str, str, str], str], limit: int) -> List[Dict[str, Any]]:
    """
    One time-based test per parameter the crawl found, built around the value
    the crawl saw there so the payload extends a real value rather than
    replacing it.

    Args:
        endpoints: Injection paths like `/ping?host={{payload}}`.
        forms: Form inventory entries `{method, path, inputs}`.
        base_url: Address the scan starts from, for host and scheme.
        values: `(method, path, parameter)` to the value the crawl saw.
        limit: Most parameters to test.

    Returns:
        `{method, parameter, affected_url, timing}`, where timing is a list of
        `{slow, control}` request pairs and each request is `{url, body}`.
    """

    points = probe_points(endpoints, forms, base_url, SENTINEL)[:limit]
    out: List[Dict[str, Any]] = []

    for point in points:
        value = values.get((point['method'], urlsplit(point['url']).path, point['parameter'])) or '1'
        timing = [{'slow': _fill(point, f'{value}{slow}'), 'control': _fill(point, f'{value}{ctrl}')} for _label, slow, ctrl in PAYLOADS]

        out.append({
            'method':       point['method'],
            'parameter':    point['parameter'],
            'affected_url': point['url'].replace(SENTINEL, quote_plus(value)).split('?', 1)[0],
            'timing':       timing,
        })

    return out
