"""
How flows are shaped for agents: disclosed by policy, bodies clipped.
"""

from typing import Any, Dict, List, Optional

from app.core.signatures.markup import reflections
from app.mcp.disclosure import Disclosure
from app.schemas.proxy import FlowDetail, MessageBody


BODY_CHARS = 20_000

BODY_BYTES = 64 * 1024

BODY_BYTES_MAX = 1024 * 1024


def clipped_body(body: Optional[Dict[str, Any]], limit: int) -> Optional[Dict[str, Any]]:
    """
    Cut long display content of a serialised body.

    Base64 content is cut on a 4-character boundary so it stays decodable.

    Args:
        body: Serialised MessageBody, or None.
        limit: Maximum characters of content.

    Returns:
        The body with `clipped` and `content_chars` added, or None.
    """

    if body is None:
        return None

    content = body['content']
    length = len(content)
    cut = limit if body['encoding'] == 'utf-8' else limit - limit % 4

    body['content_chars'] = length
    body['clipped'] = length > cut

    if length > cut:
        body['content'] = content[:cut]

    return body


def _reflected(flow: FlowDetail) -> List[Dict[str, str]]:
    """
    How values with quotes or tags came back, worked out by reading the
    page as a browser does, so an agent need not judge the encoding.
    """

    answer = flow.response_body

    if answer is None or answer.encoding != 'utf-8':
        return []

    sent = flow.request_body
    form = sent.content if sent is not None and sent.encoding == 'utf-8' and any(name.lower() == 'content-type' and 'x-www-form-urlencoded' in value.lower() for name, value in flow.request_headers) else None

    return reflections(flow.url, form, dict(flow.response_headers), answer.content)


def flow_result(flow: FlowDetail, disclosure: Disclosure, limit: int) -> Dict[str, Any]:
    """
    Serialise a flow for an agent: disclosed by policy, bodies clipped.

    Redaction runs on the whole body before clipping, so a secret that
    crosses the cut is still masked.

    Args:
        flow: Flow detail.
        disclosure: Disclosure of this call.
        limit: Maximum characters per body.

    Returns:
        JSON-compatible flow with the `redacted` flag.
    """

    data = disclosure.flow(flow)
    omitted = any(body and body.get('omitted') for body in (data.get('request_body'), data.get('response_body')))
    reflected = [] if omitted else _reflected(flow)

    if reflected:
        data['reflected'] = reflected

    data['request_body'] = clipped_body(data.get('request_body'), limit)
    data['response_body'] = clipped_body(data.get('response_body'), limit)

    return {**data, **disclosure.marker}


def body_mime(body: Optional[MessageBody]) -> Optional[str]:
    """
    Media type of a display body, if any.
    """

    return body.mime if body else None
