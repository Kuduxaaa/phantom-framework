"""
Which captured requests are worth sending as somebody else.

Left out: requests that change data unless they were asked for, sign-out
addresses (they would end the sessions the check needs), page assets,
WebSocket sessions, requests whose stored body is incomplete, requests
the server answered with an error of the request itself (no such page, a
bad parameter), and the same request captured twice.
"""

import hashlib
import re

from typing import Optional

from app.core.sign_out import signs_out
from app.models import FlowSource, ProxyFlow


SAFE_METHODS = frozenset({'GET', 'HEAD'})

UNSAFE_METHODS = frozenset({'POST', 'PUT', 'PATCH', 'DELETE'})

ERROR_ANSWERS = frozenset({400, 404, 405, 410, 422})
"""
Statuses that say there was nothing at the address, so there is nothing
another account could read. A 401 or 403 is not one of them: the session
may have ended, and the owner is asked again.
"""

SIGNED_OUT_LABEL = 'signed out'

SENT_LABEL = re.compile(rf'^(p\d+|{SIGNED_OUT_LABEL})$')

ASSET_PATH = re.compile(r'\.(js|mjs|css|map|png|jpe?g|gif|svg|ico|webp|avif|woff2?|ttf|otf|eot|mp4|webm|mp3)$', re.I)

ASSET_MIME = re.compile(r'^(font/|video/|audio/|text/css|text/javascript|application/(x-)?javascript|application/font)', re.I)


def request_key(flow: ProxyFlow) -> str:
    """
    The same request captured twice has the same key: method, address
    and body.
    """

    return hashlib.sha256(f'{flow.method} {flow.url} {flow.request_sha or ""}'.encode('utf-8', 'surrogatepass')).hexdigest()


def sent_by_check(flow: ProxyFlow) -> bool:
    """
    Whether an access check sent this request itself. Its sign-in was put
    in by the check, so it says nothing about who the page belongs to.
    """

    return flow.source == FlowSource.REPLAY and bool(SENT_LABEL.match(flow.session_label or ''))


def skip_reason(flow: ProxyFlow, unsafe: bool) -> Optional[str]:
    """
    Why a captured request is left out.

    Args:
        flow: Captured request.
        unsafe: Requests that change data were asked for.

    Returns:
        `websocket`, `sign_out`, `asset`, `changes_data`, `method`,
        `incomplete`, `no_answer` or `error_answer`; None to send it.
    """

    method = flow.method.upper()

    if flow.kind == 'websocket':
        return 'websocket'

    if signs_out(flow.url):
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

    if flow.status_code in ERROR_ANSWERS:
        return 'error_answer'

    return None
