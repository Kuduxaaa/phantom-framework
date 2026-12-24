"""
The signature syntax the engine supports, and the clear refusal of
anything else (`docs/reference/signatures/index.md`, "Supported fields").

Every key a signature may use is listed here by where it may appear: at
the top level, in a request block, in a matcher, in an extractor. A key
outside these lists is refused when the signature is saved, never
silently dropped: a template written for another engine (an `http:`
block, `threads`, a DNS or headless protocol) would otherwise look valid
and do less than its author expects. Keys known from other engines get
an explanation of what Phantom does instead.
"""

from typing import Any, Dict, FrozenSet, List


TOP_LEVEL: FrozenSet[str] = frozenset({
    'id', 'name', 'version', 'author', 'description', 'severity', 'type', 'tags', 'references', 'info',
    'cve_id', 'cwe_id', 'cvss_score', 'variables', 'requests', 'matchers', 'matchers-condition', 'extractors',
    'stop-at-first-match',
})

REQUEST: FrozenSet[str] = frozenset({
    'id', 'method', 'path', 'raw', 'headers', 'body', 'redirects', 'follow-redirects', 'max-redirects',
    'matchers', 'matchers-condition', 'extractors', 'payloads', 'attack', 'req-condition', 'stop-at-first-match',
})

MATCHER: FrozenSet[str] = frozenset({
    'type', 'condition', 'part', 'negative', 'name', 'internal', 'words', 'case-insensitive', 'regex', 'status',
    'size', 'binary', 'dsl', 'script', 'tags',
})

EXTRACTOR: FrozenSet[str] = frozenset({
    'type', 'name', 'part', 'internal', 'regex', 'group', 'kval', 'json', 'xpath', 'dsl',
})

EXPLAINED: Dict[str, str] = {
    'http':           'request blocks go under `requests`',
    'dns':            'only HTTP request blocks are supported',
    'network':        'only HTTP request blocks are supported',
    'tcp':            'only HTTP request blocks are supported',
    'headless':       'only HTTP request blocks are supported',
    'file':           'only HTTP request blocks are supported',
    'code':           'signatures never run code',
    'javascript':     'signatures never run code',
    'workflows':      'workflows are not part of signatures',
    'flow':           'requests run in order; there is no flow language',
    'self-contained': 'every request is sent to the scanned target',
    'threads':        'requests run with the scan\'s concurrency',
    'cookie-reuse':   'requests in a scan share the target\'s cookies as the client keeps them',
    'race':           'race-condition requests are not supported',
    'pipeline':       'HTTP pipelining is not supported',
    'unsafe':         'requests are always sent as valid HTTP',
    'interactsh':     'out-of-band interaction servers are not supported',
}


def unknown(keys: Any, allowed: FrozenSet[str], where: str) -> List[str]:
    if not isinstance(keys, dict):
        return []

    problems = []

    for key in keys:
        if key in allowed:
            continue

        reason = EXPLAINED.get(str(key))
        problems.append(f'{where}: `{key}` is not supported{f" ({reason})" if reason else ""}')

    return problems


def unsupported_fields(data: Dict[str, Any]) -> List[str]:
    """
    Every key of a raw signature that the engine does not support, with
    where it is and, for keys known from other engines, why.
    """

    problems = unknown(data, TOP_LEVEL, 'top level')

    for index, matcher in enumerate(data.get('matchers') or []):
        problems += unknown(matcher, MATCHER, f'matcher {index + 1}')

    for index, extractor in enumerate(data.get('extractors') or []):
        problems += unknown(extractor, EXTRACTOR, f'extractor {index + 1}')

    for number, request in enumerate(data.get('requests') or [], start=1):
        problems += unknown(request, REQUEST, f'request {number}')

        if isinstance(request, dict):
            for index, matcher in enumerate(request.get('matchers') or []):
                problems += unknown(matcher, MATCHER, f'request {number}, matcher {index + 1}')

            for index, extractor in enumerate(request.get('extractors') or []):
                problems += unknown(extractor, EXTRACTOR, f'request {number}, extractor {index + 1}')

    return problems
