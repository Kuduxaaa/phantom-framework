"""
Evidence requests as the text a report prints: the request and the
response with their headers, bodies decoded and cut to a readable length.
"""

import re

from http import HTTPStatus
from typing import Any, List, Optional, Tuple

from app.models import ProxyFlow
from app.runtime.flows import present_body


HEAD_LIMIT = 4_000

BODY_LIMIT = 3_000
"""
Characters of the headers and of the body printed.
"""

PARTIAL_WORD = re.compile(r'[^\s",;&<>]+$')


def cut(text: str, limit: int) -> str:
    """
    A text cut to a limit, saying how much is left out. The word the cut
    falls in goes too: half a token would no longer be recognised, and
    masked, as a credential.
    """

    if len(text) <= limit:
        return text

    kept = PARTIAL_WORD.sub('', text[:limit])

    return f'{kept.rstrip()}\n[{len(text) - len(kept):,} more characters]'


def body_text(data: Optional[bytes], size: int, truncated: bool, headers: List[Tuple[str, str]]) -> str:
    """
    A stored body as text, or a line naming what a binary one is.
    """

    body = present_body(data, size, truncated, headers)

    if body is None:
        return ''

    return cut(body.content, BODY_LIMIT) if body.encoding == 'utf-8' else f'[{size:,} bytes of {body.mime}]'


def message(start: str, headers: Any, data: Optional[bytes], size: int, truncated: bool) -> str:
    """
    One HTTP message: start line, headers, blank line, body.
    """

    pairs = [(str(name), str(value)) for name, value in headers or []]
    head = cut('\n'.join([start, *(f'{name}: {value}' for name, value in pairs)]), HEAD_LIMIT)
    body = body_text(data, size, truncated, pairs)

    return f'{head}\n\n{body}' if body else head


def phrase(status: int) -> str:
    """
    The standard reason of a status, '' for an unknown one.
    """

    try:
        return f' {HTTPStatus(status).phrase}'

    except ValueError:
        return ''


def exchange_text(flow: ProxyFlow) -> Tuple[str, str]:
    """
    The request and the response of a flow; the response is empty when
    none arrived.
    """

    version = flow.http_version or 'HTTP/1.1'
    target = f'{flow.path}?{flow.query}' if flow.query else flow.path
    request = message(f'{flow.method} {target} {version}', flow.request_headers, flow.request_body, flow.request_size or 0, bool(flow.request_truncated))

    if flow.status_code is None:
        return request, ''

    response = message(f'{version} {flow.status_code}{phrase(flow.status_code)}', flow.response_headers, flow.response_body, flow.response_size or 0, bool(flow.response_truncated))

    return request, response
