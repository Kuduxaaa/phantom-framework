"""
Flow mapping and presentation helpers.

Converts captured exchanges into ProxyFlow rows and ProxyFlow rows into API
schemas. Shared by the proxy runtime (captured traffic) and the replay tool.
"""

import base64
import codecs
import mimetypes

from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Tuple

from app.core.proxy.capture import CapturedExchange
from app.core.proxy.content import content_codings, decode_content, is_textual, media_type, sniff_mime
from app.core.scope import ScopePolicy
from app.core.scope_patterns import join_port
from app.core.wire_text import storable, storable_pairs
from app.models import FlowSource, ProxyFlow, WsSession
from app.repositories.annotation_mark import AnnotationMark
from app.schemas.proxy import BodyKind, BodyPart, FlowDetail, FlowSummary, MessageBody
from app.schemas.websocket import WsSessionSummary


def flow_values(
    exchange: CapturedExchange,
    vault_id: int,
    policy:   ScopePolicy,
    source:   FlowSource = FlowSource.PROXY,
    label:    Optional[str] = None,
) -> Dict[str, Any]:
    """
    Map a captured exchange onto ProxyFlow columns.

    Args:
        exchange: Finished exchange.
        vault_id: Vault the flow belongs to.
        policy: Vault scope used to flag the flow.
        source: Proxy capture or replay.
        label: Session label in effect when the exchange finished.

    Returns:
        Column values.
    """

    return {
        'vault_id':           vault_id,
        'source':             source,
        'method':             exchange.method[:16],
        'scheme':             exchange.scheme,
        'host':               exchange.host[:255],
        'port':               exchange.port,
        'path':               storable(exchange.path),
        'query':              storable(exchange.query),
        'http_version':       exchange.http_version,
        'request_headers':    storable_pairs(exchange.request_headers),
        'request_body':       exchange.request.getvalue() or None,
        'request_size':       exchange.request.size,
        'request_truncated':  exchange.request.truncated,
        'status_code':        exchange.status_code,
        'response_headers':   storable_pairs(exchange.response_headers),
        'response_body':      exchange.response.getvalue() or None,
        'response_size':      exchange.response.size,
        'response_truncated': exchange.response.truncated,
        'mime_type':          storable(exchange.mime_type),
        'duration_ms':        exchange.duration_ms,
        'in_scope':           policy.covers_host(join_port(exchange.host, exchange.port)),
        'error':              exchange.error,
        'intercepted':        exchange.intercepted,
        'edited':             exchange.edited,
        'kind':               exchange.kind,
        'session_label':      label,
    }


def _header(headers: List[Tuple[str, str]], name: str) -> Optional[str]:
    """
    Find a header value by name.

    Args:
        headers: Header pairs.
        name: Lower-case header name.

    Returns:
        First matching value or None.
    """

    for key, value in headers:
        if key.lower() == name:
            return value

    return None


def _as_text(data: bytes, mime: Optional[str], partial: bool) -> Optional[str]:
    """
    Decode a body as UTF-8 text when its media type allows it.

    Args:
        data: Body bytes.
        mime: Declared or sniffed media type, None when unknown.
        partial: The bytes may end inside a multi-byte character.

    Returns:
        Text, or None for binary content.
    """

    if mime is not None and not is_textual(mime):
        return None

    try:
        if partial:
            return codecs.getincrementaldecoder('utf-8')().decode(data, final=False)

        return data.decode('utf-8')

    except UnicodeDecodeError:
        return None


def _kind(mime: str, text: Optional[str]) -> BodyKind:
    """
    Choose how a body is displayed.

    Args:
        mime: Media type.
        text: Text content, None when binary.

    Returns:
        'image' for image/* (SVG included), 'text' for text, else 'binary'.
    """

    if mime.startswith('image/'):
        return 'image'

    return 'text' if text is not None else 'binary'


def present_body(
    data:      Optional[bytes],
    size:      int,
    truncated: bool,
    headers:   List[Tuple[str, str]],
) -> Optional[MessageBody]:
    """
    Prepare a stored body for display.

    The stored bytes are not modified. Content codings are removed on a
    bounded copy (see `app.core.proxy.content`); a body whose coding is
    unknown or invalid is shown as stored. The media type comes from
    Content-Type, or is sniffed from the bytes when the header is missing.
    A body is text when it decodes as UTF-8 and its media type is textual
    or unknown; anything else is returned as base64.

    Args:
        data: Stored bytes.
        size: Original size on the wire.
        truncated: Whether storage truncated the body.
        headers: Message headers.

    Returns:
        MessageBody, or None for an empty body.
    """

    if not data:
        return None

    coding = _header(headers, 'content-encoding')
    result = decode_content(data, coding)
    content = result.data

    mime = media_type(_header(headers, 'content-type')) or sniff_mime(content)
    text = _as_text(content, mime, partial=truncated or result.truncated)
    mime = mime or ('text/plain' if text is not None else 'application/octet-stream')

    return MessageBody(
        encoding          = 'utf-8' if text is not None else 'base64',
        content           = text if text is not None else base64.b64encode(content).decode('ascii'),
        size              = size,
        truncated         = truncated,
        mime              = mime,
        kind              = _kind(mime, text),
        content_encoding  = coding,
        decoded           = result.decoded,
        decoded_truncated = result.truncated,
    )


@dataclass
class BodyContent:
    """
    A stored body prepared for download.

    Attributes:
        data: Raw stored bytes, or their decoded copy.
        media_type: Content type to serve the bytes with.
        filename: Suggested download file name.
    """

    data:       bytes
    media_type: str
    filename:   str


def body_content(flow: ProxyFlow, part: BodyPart, decoded: bool) -> Optional[BodyContent]:
    """
    Raw or decoded bytes of one side of a flow.

    Bytes that still carry a content coding are served as
    application/octet-stream, because their declared media type describes
    the decoded representation.

    Args:
        flow: ProxyFlow entity.
        part: 'request' or 'response'.
        decoded: Remove content codings (bounded) before returning.

    Returns:
        BodyContent, or None when that side has no body.
    """

    data = flow.request_body if part == 'request' else flow.response_body
    headers = [tuple(pair) for pair in (flow.request_headers if part == 'request' else flow.response_headers) or []]

    if not data:
        return None

    coding = _header(headers, 'content-encoding')
    coded = bool(content_codings(coding))

    if decoded and coded:
        result = decode_content(data, coding)
        data = result.data
        coded = not result.decoded

    mime = 'application/octet-stream'

    if not coded:
        mime = media_type(_header(headers, 'content-type')) or sniff_mime(data) or mime

    extension = mimetypes.guess_extension(mime) or '.bin'

    return BodyContent(
        data       = data,
        media_type = mime,
        filename   = f'flow-{flow.id}-{part}{extension}',
    )


def summary(flow: ProxyFlow, mark: Optional[AnnotationMark] = None, session: Optional[WsSession] = None) -> FlowSummary:
    """
    Serialise a flow for history lists.

    Args:
        flow: ProxyFlow entity.
        mark: The flow's bookmark and tags, if it has an annotation.
        session: Its WebSocket session summary, if it has one.

    Returns:
        FlowSummary.
    """

    result = FlowSummary.model_validate(flow)
    update: Dict[str, Any] = {}

    if mark is not None:
        update.update({'bookmarked': mark.bookmarked, 'tag_ids': list(mark.tag_ids)})

    if session is not None:
        update['websocket'] = WsSessionSummary.model_validate(session)

    return result.model_copy(update=update) if update else result


def detail(flow: ProxyFlow, session: Optional[WsSession] = None) -> FlowDetail:
    """
    Serialise a flow with headers and bodies.

    Args:
        flow: ProxyFlow entity.
        session: Its WebSocket session summary, if it has one.

    Returns:
        FlowDetail.
    """

    request_headers = [tuple(pair) for pair in flow.request_headers or []]
    response_headers = [tuple(pair) for pair in flow.response_headers or []]

    return FlowDetail(
        **summary(flow, session=session).model_dump(),
        url              = flow.url,
        http_version     = flow.http_version,
        request_headers  = request_headers,
        response_headers = response_headers,
        request_body     = present_body(flow.request_body, flow.request_size or 0, flow.request_truncated, request_headers),
        response_body    = present_body(flow.response_body, flow.response_size or 0, flow.response_truncated, response_headers),
    )
