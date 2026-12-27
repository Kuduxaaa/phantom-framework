"""
Prepare stored flows for a HAR export: decode, redact, clip.

Bodies go through `prepare_body_export`, the same function body
downloads use, so a redacted HAR masks exactly what a redacted download
masks. Raw bytes that still carry a content coding cannot be masked, so
a redacted export writes decoded bytes when available and marks omitted
bodies in `_phantom.body_omitted`.
"""

from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Tuple

from app.core.har import HarBody, HarExchange
from app.core.har.fields import header
from app.core.proxy.content import content_codings, content_encoding, decode_content, media_type, sniff_mime
from app.core.redaction import prepare_body_export, redact_headers, redact_text, redact_url
from app.models import ProxyFlow, WsFrame, WsSession
from app.repositories import AnnotationMark
from app.schemas.proxy import BodyPart
from app.services.har.websocket import har_messages, session_fields


OCTET_STREAM = 'application/octet-stream'

SessionFrames = Tuple[Optional[WsSession], List[WsFrame]]


@dataclass(frozen=True)
class HarOptions:
    """
    How flows are written.

    Attributes:
        redact: Mask credentials in URLs, headers, bodies and errors.
        decoded: Remove content codings from bodies (HAR's convention);
            False writes the stored bytes, base64 when they are coded.
        clip: Keep at most this many bytes per body (MCP), None for all.
    """

    redact:  bool
    decoded: bool = True
    clip:    Optional[int] = None


def flow_body(flow: ProxyFlow, part: BodyPart, options: HarOptions) -> Optional[HarBody]:
    """
    One body of a flow as the export writes it.

    Args:
        flow: Stored flow.
        part: 'request' or 'response'.
        options: Export options.

    Returns:
        HarBody, or None when that side has no body.
    """

    stored = flow.request_body if part == 'request' else flow.response_body
    pairs = [tuple(pair) for pair in (flow.request_headers if part == 'request' else flow.response_headers) or []]

    if not stored:
        return None

    coding = content_encoding(pairs)
    result = decode_content(stored, coding)
    declared = media_type(header(pairs, 'content-type'))
    plain_mime = declared or sniff_mime(result.data) or OCTET_STREAM

    requested = result.data if options.decoded else stored
    has_coding = bool(content_codings(coding))
    plain = None if has_coding and not result.decoded else result.data
    export = prepare_body_export(requested, plain, plain_mime, 'redact' if options.redact else 'reveal')
    decoded = result.decoded and (options.decoded or export.decoded)
    coded = has_coding and not decoded

    data = export.data or b''
    clipped = options.clip is not None and len(data) > options.clip

    return HarBody(
        data              = data[:options.clip] if clipped else data,
        mime              = OCTET_STREAM if coded else plain_mime,
        size              = (flow.request_size if part == 'request' else flow.response_size) or len(stored),
        truncated         = bool(flow.request_truncated if part == 'request' else flow.response_truncated),
        decoded           = decoded,
        decoded_truncated = decoded and result.truncated,
        clipped           = clipped,
        omitted           = export.data is None,
    )


def phantom_fields(
    flow:    ProxyFlow,
    mark:    Optional[AnnotationMark],
    tags:    Dict[int, str],
    bodies:  Tuple[Optional[HarBody], Optional[HarBody]],
    options: HarOptions,
) -> Dict[str, Any]:
    """
    The entry's `_phantom` field.
    """

    request, response = bodies
    error = redact_text(flow.error) if options.redact and flow.error else flow.error

    fields: Dict[str, Any] = {
        'flow_id':      flow.id,
        'source':       flow.source.value,
        'in_scope':     flow.in_scope,
        'bookmarked':   bool(mark and mark.bookmarked),
        'tags':         [tags[tag_id] for tag_id in (mark.tag_ids if mark else []) if tag_id in tags],
        'truncated':    {'request': bool(flow.request_truncated), 'response': bool(flow.response_truncated)},
        'decoded':      {'request': bool(request and request.decoded), 'response': bool(response and response.decoded)},
        'intercepted':  flow.intercepted,
        'edited':       flow.edited,
        'error':        error,
        'import_batch': flow.import_batch,
        'kind':         flow.kind,
    }

    omitted = {'request': bool(request and request.omitted), 'response': bool(response and response.omitted)}
    if any(omitted.values()):
        fields['body_omitted'] = omitted

    if options.clip is not None:
        fields['clipped'] = {'request': bool(request and request.clipped), 'response': bool(response and response.clipped)}

    return fields


def flow_exchange(
    flow:      ProxyFlow,
    mark:      Optional[AnnotationMark],
    tags:      Dict[int, str],
    options:   HarOptions,
    websocket: Optional[SessionFrames] = None,
) -> HarExchange:
    """
    A stored flow prepared for `build_entry`.

    Args:
        flow: Stored flow.
        mark: Its bookmark and tag ids, if annotated.
        tags: Tag names of the workspace by id.
        options: Export options.
        websocket: Session summary and frames of a WebSocket flow.

    Returns:
        HarExchange.
    """

    request_headers: List[Tuple[str, str]] = [tuple(pair) for pair in flow.request_headers or []]
    response_headers: List[Tuple[str, str]] = [tuple(pair) for pair in flow.response_headers or []]
    url = flow.url

    if options.redact:
        request_headers = redact_headers(request_headers)
        response_headers = redact_headers(response_headers)
        url = redact_url(url)

    bodies = (flow_body(flow, 'request', options), flow_body(flow, 'response', options))
    phantom = phantom_fields(flow, mark, tags, bodies, options)
    messages = None

    if websocket is not None:
        session, frames = websocket
        messages = har_messages(frames, options.redact, options.clip)
        phantom['websocket'] = session_fields(session, len(messages), options.redact)

    return HarExchange(
        url                = url,
        query              = url.partition('?')[2] if flow.query else None,
        method             = flow.method,
        http_version       = flow.http_version,
        request_headers    = request_headers,
        request_body       = bodies[0],
        status_code        = flow.status_code,
        response_headers   = response_headers,
        response_body      = bodies[1],
        finished_at        = flow.created_at,
        duration_ms        = flow.duration_ms,
        phantom            = phantom,
        websocket_messages = messages,
    )
