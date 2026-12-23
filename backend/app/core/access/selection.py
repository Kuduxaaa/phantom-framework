"""
Which captured requests are worth sending as somebody else.

Left out: requests that change data unless they were asked for, sign-out
addresses (they would end the sessions the check needs), page assets,
WebSocket sessions, requests whose stored body is incomplete, and the
same request captured twice.
"""

import hashlib
import re

from typing import Optional

from app.models import ProxyFlow


SAFE_METHODS = frozenset({'GET', 'HEAD'})

UNSAFE_METHODS = frozenset({'POST', 'PUT', 'PATCH', 'DELETE'})

SIGN_OUT = re.compile(r'(^|[/_.\-?&=])(log[-_]?(out|off)|sign[-_]?(out|off)|end[-_]?session|revoke)($|[/_.\-?&=])', re.I)

ASSET_PATH = re.compile(r'\.(js|mjs|css|map|png|jpe?g|gif|svg|ico|webp|avif|woff2?|ttf|otf|eot|mp4|webm|mp3)$', re.I)

ASSET_MIME = re.compile(r'^(font/|video/|audio/|text/css|text/javascript|application/(x-)?javascript|application/font)', re.I)


def request_key(flow: ProxyFlow) -> str:
    """
    The same request captured twice has the same key: method, address
    and body.
    """

    return hashlib.sha256(f'{flow.method} {flow.url} {flow.request_sha or ""}'.encode('utf-8', 'surrogatepass')).hexdigest()


def skip_reason(flow: ProxyFlow, unsafe: bool) -> Optional[str]:
    """
    Why a captured request is left out.

    Args:
        flow: Captured request.
        unsafe: Requests that change data were asked for.

    Returns:
        `websocket`, `sign_out`, `asset`, `changes_data`, `method`,
        `incomplete` or `no_answer`; None to send it.
    """

    method = flow.method.upper()

    if flow.kind == 'websocket':
        return 'websocket'

    if SIGN_OUT.search(flow.path) or (flow.query and SIGN_OUT.search(f'?{flow.query}')):
        return 'sign_out'

    if ASSET_PATH.search(flow.path) or ASSET_MIME.match(flow.mime_type or ''):
        return 'asset'

    if method in UNSAFE_METHODS and not unsafe:
        return 'changes_data'

    if method not in SAFE_METHODS and method not in UNSAFE_METHODS:
        return 'method'

    if flow.request_truncated:
        return 'incomplete'

    if method not in SAFE_METHODS and flow.status_code is None:
        return 'no_answer'

    return None
