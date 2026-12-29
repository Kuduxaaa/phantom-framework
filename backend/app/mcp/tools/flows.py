"""
HTTP history tools: list, read, download, replay and clear flows.

Results pass through the MCP redaction policy: credentials in URLs,
headers and bodies are masked unless the user's policy reveals them.
Replays may copy masked values from flow_get; with `from_flow_id` they are
swapped back to the stored originals before sending.
"""

import base64

from typing import Annotated, Any, Dict, List, Literal, Optional, Tuple

from pydantic import Field

from app.core.agents.permissions import Action, Resource
from app.core.annotations.limits import MAX_QUERY_HOSTS, MAX_QUERY_METHODS, MAX_QUERY_TAGS
from app.core.exceptions import PermissionDeniedError
from app.core.redaction import redact_bytes
from app.mcp.disclosure import RevealSecrets
from app.core.workstation import refuse_workstation_control
from app.core.redaction.restore import keeps_body, keeps_headers, refuse_moved_credentials, refuse_placeholders, restore_body, restore_headers
from app.mcp.toolkit import Toolkit
from app.mcp.tools.flow_views import BODY_BYTES, BODY_BYTES_MAX, BODY_CHARS, body_mime, flow_result
from app.mcp.tools.params import BodyChars, FlowId, TextArgument
from app.repositories import FlowFilter
from app.schemas.annotations.view_query import Host, Method, StatusClass
from app.schemas.proxy import BodyPart, HostSummary, ReplayRequest


def register(toolkit: Toolkit) -> None:
    """
    Register the history and replay tools.

    Args:
        toolkit: Tool registry bound to the runtime.
    """

    api_prefix = toolkit.container.settings.API_V1_PREFIX

    @toolkit.tool('flow_list', requires=(Resource.HTTP_EVIDENCE, Action.READ), read_only=True)
    async def flow_list(
        before_id:      Annotated[Optional[int], Field(description='Cursor: only flows with a smaller id (use next_before_id).')] = None,
        in_scope:       Annotated[Optional[bool], Field(description='Only in-scope (true) or out-of-scope (false) flows.')] = None,
        host:           Annotated[Optional[str], Field(description='Exact host.', max_length=255)] = None,
        method:         Annotated[Optional[str], Field(description='HTTP method, e.g. "POST".', max_length=16)] = None,
        status_class:   Annotated[Optional[int], Field(ge=1, le=5, description='Status class: 2 = 2xx, 4 = 4xx, ...')] = None,
        search:         Annotated[Optional[str], Field(description='Words in the host or path, and operators status:404 (or 4xx), method:post, host:, path:, port:, type:json, body:"text", since:2026-11-30, until:2026-11-30T18:00.', max_length=255)] = None,
        hosts:          Annotated[Optional[List[Host]], Field(description='Any of these exact hosts.', max_length=MAX_QUERY_HOSTS)] = None,
        methods:        Annotated[Optional[List[Method]], Field(description='Any of these methods.', max_length=MAX_QUERY_METHODS)] = None,
        status_classes: Annotated[Optional[List[StatusClass]], Field(description='Any of these status classes (1-5).', max_length=5)] = None,
        tag:            Annotated[Optional[List[int]], Field(description='Flows carrying any of these tag ids (from tag_list).', max_length=MAX_QUERY_TAGS)] = None,
        bookmarked:     Annotated[Optional[bool], Field(description='Only bookmarked (true) or not bookmarked (false) flows.')] = None,
        view_id:        Annotated[Optional[int], Field(description='Saved history view (from view_list) whose query must also hold.')] = None,
        kind:           Annotated[Optional[Literal['http', 'websocket']], Field(description='Only HTTP exchanges or only WebSocket sessions.')] = None,
        limit:          Annotated[int, Field(ge=1, le=1000, description='Page size.')] = 50,
    ) -> Dict[str, Any]:
        """
        Page through the workspace's HTTP history (proxy captures and replays), newest first.

        Every filter is evaluated by the server and all of them must hold;
        host, method, status class and tag values are alternatives. Pass
        next_before_id back as before_id to get the next page; it is null on
        the last page. Credentials in paths and queries are masked by the
        MCP redaction policy.

        Returns:
            {flows: [FlowSummary {id, source, method, scheme, host, port, path,
            query, status_code, response_size, mime_type, duration_ms,
            in_scope, error, intercepted, edited, kind, websocket (session
            summary of a WebSocket flow: frame counts, bytes, close code; read
            its messages with ws_frames_list), bookmarked, tag_ids,
            created_at}], next_before_id, redacted}.
        """

        disclosure = await toolkit.disclosure()

        criteria = FlowFilter(
            before_id      = before_id,
            in_scope       = in_scope,
            hosts          = [*([host] if host else []), *(hosts or [])],
            methods        = [*([method] if method else []), *(methods or [])],
            status_classes = [*([status_class] if status_class else []), *(status_classes or [])],
            search         = search,
            tag_ids        = tag or [],
            bookmarked     = bookmarked,
            kind           = kind,
            view_id        = view_id,
            limit          = limit,
        )

        async with toolkit.services() as services:
            flows = await services.proxy.history(criteria)

        return {
            'flows':          disclosure.flows(flows),
            'next_before_id': flows[-1].id if len(flows) == limit else None,
            **disclosure.marker,
        }

    @toolkit.tool('flow_hosts', requires=(Resource.HTTP_EVIDENCE, Action.READ), read_only=True)
    async def flow_hosts() -> List[HostSummary]:
        """
        Hosts seen in the workspace's HTTP history with request counts.

        Returns:
            [{host, in_scope, count}].
        """

        async with toolkit.services() as services:
            return await services.proxy.hosts()

    @toolkit.tool('flow_get', requires=(Resource.HTTP_EVIDENCE, Action.READ), read_only=True)
    async def flow_get(
        flow_id:        FlowId,
        max_body_chars: BodyChars = BODY_CHARS,
        reveal_secrets: RevealSecrets = None,
    ) -> Dict[str, Any]:
        """
        Full request and response of one flow, with bodies prepared for reading.

        Bodies have content codings (gzip, br, ...) removed for display:
        `content` is UTF-8 text or base64 (`encoding`), `decoded` tells whether
        a coding was removed, `truncated` whether storage kept only the start,
        `clipped` whether this answer cut the content. Under redaction, an
        undecodable body has empty `content` and `omitted: undecodable_body`.
        The exact stored bytes are available from flow_body when the policy
        allows revealing them. Credentials are masked as
        "•••••••• (<kind>, <n> chars)" unless the policy reveals them
        (`redacted` tells which).

        Returns:
            FlowDetail: summary fields plus url, http_version,
            request_headers / response_headers ([[name, value]]),
            request_body / response_body, redacted.
        """

        disclosure = await toolkit.disclosure(reveal_secrets)

        async with toolkit.services() as services:
            flow = await services.proxy.get(flow_id)

        return flow_result(flow, disclosure, max_body_chars)

    @toolkit.tool('flow_body', requires=(Resource.HTTP_EVIDENCE, Action.READ), read_only=True)
    async def flow_body(
        flow_id:        FlowId,
        part:           Annotated[BodyPart, Field(description='"request" or "response".')],
        decoded:        Annotated[bool, Field(description='Remove content codings first; false returns the raw stored bytes.')] = False,
        offset:         Annotated[int, Field(ge=0, description='First byte to return.')] = 0,
        max_bytes:      Annotated[int, Field(ge=1, le=BODY_BYTES_MAX, description='Maximum bytes to return (up to 1 MiB).')] = BODY_BYTES,
        reveal_secrets: RevealSecrets = None,
    ) -> Dict[str, Any]:
        """
        Bytes of a stored body as base64, in slices.

        Use for binary content or when flow_get clipped a body. Request the
        next slice with offset = offset + length while `more` is true. When
        the policy redacts, the bytes are the redacted body, offsets and
        total_bytes refer to it, and raw bytes of a body with a content
        coding are refused. Use decoded=true when the coding is supported.

        Returns:
            {flow_id, part, decoded, media_type, filename, total_bytes, offset,
            length, more, data (base64), redacted}.
        """

        disclosure = await toolkit.disclosure(reveal_secrets)

        async with toolkit.services() as services:
            body = await services.proxy.body(flow_id, part, decoded)
            data = body.data

            if not disclosure.reveal:
                if body.coded:
                    message = 'This body could not be decoded for redaction' if decoded else (
                        'Raw bytes with a content coding cannot be redacted; call again with decoded=true'
                    )
                    raise PermissionDeniedError(message, details={'policy': 'redaction.mcp'})

                data = redact_bytes(data, body.media_type)

        chunk = data[offset:offset + max_bytes]

        return {
            'flow_id':     flow_id,
            'part':        part,
            'decoded':     decoded,
            'media_type':  body.media_type,
            'filename':    body.filename,
            'total_bytes': len(data),
            'offset':      offset,
            'length':      len(chunk),
            'more':        offset + len(chunk) < len(data),
            'data':        base64.b64encode(chunk).decode('ascii'),
            **disclosure.marker,
        }

    @toolkit.tool('flow_replay', requires=(Resource.TESTING, Action.EXECUTE), open_world=True)
    async def flow_replay(
        method:         Annotated[str, Field(description='HTTP method, e.g. "GET".')],
        url:            Annotated[str, Field(description='Absolute URL; the host must be in the workspace scope.')],
        headers:        Annotated[Optional[List[Tuple[str, str]]], Field(description='Ordered [[name, value]] pairs; Content-Length is recomputed.')] = None,
        body:           Annotated[TextArgument, Field(description='Request body as UTF-8 text.')] = None,
        timeout:        Annotated[int, Field(ge=1, le=300, description='Seconds to wait for the response.')] = 30,
        from_flow_id:   Annotated[Optional[int], Field(description=(
            'Flow the request was copied from: masked header values and an unchanged masked body taken from '
            'its flow_get are replaced with the stored originals before sending.'
        ))] = None,
        max_body_chars: BodyChars = BODY_CHARS,
        reveal_secrets: RevealSecrets = None,
    ) -> Dict[str, Any]:
        """
        Send an HTTP request (the Repeater) and record it in the workspace's history.

        Copy method, URL, headers and body from flow_get to resend a captured
        request, changed or not; pass from_flow_id so masked credentials are
        sent as stored; they go only to that flow's host, so with another
        host in `url` replace them with your own. Redirects are not followed and TLS certificates are
        not verified. Network failures are reported in the flow's `error`
        field, not as a tool error. Fails with "out_of_scope" when the host
        is outside the workspace scope, "invalid_value" when masked placeholders
        would be sent, and "permission_denied" for the workstation's own
        settings or MCP endpoints.

        Returns:
            The recorded flow, like flow_get (source "replay"). For values with quotes or tags,
            `reflected` says what became of each in the answer ("encoded", "runs", ...): rely on it
            rather than on reading the encoding yourself.
        """

        disclosure = await toolkit.disclosure(reveal_secrets)
        refuse_workstation_control(url, api_prefix)

        async with toolkit.services() as services:
            pairs = headers or []

            if from_flow_id is not None:
                source = await services.proxy.get(from_flow_id)
                original = source.request_body

                text = original.content if original is not None and original.encoding == 'utf-8' else None

                if keeps_headers(pairs, source.request_headers) or (body is not None and keeps_body(body, text, 'utf-8', body_mime(original))):
                    refuse_moved_credentials(source.host, url)

                pairs = restore_headers(pairs, source.request_headers)

                if text is not None:
                    body = restore_body(body, text, 'utf-8', body_mime(original))

            if not disclosure.reveal:
                refuse_placeholders(pairs, body)

            payload = ReplayRequest.model_validate({
                'method':  method,
                'url':     url,
                'headers': pairs,
                'body':    body,
                'timeout': timeout,
            })

            flow = await services.proxy.replay(payload)

        return flow_result(flow, disclosure, max_body_chars)

    @toolkit.tool('flow_clear', requires=(Resource.HTTP_EVIDENCE, Action.DELETE), destructive=True)
    async def flow_clear() -> Dict[str, Any]:
        """
        Delete the HTTP history of a workspace; requests linked to a finding are kept.

        Needs the http_evidence delete grant; this cannot be undone.

        Returns:
            {deleted, kept}: numbers of flows.
        """

        async with toolkit.services() as services:
            return (await services.proxy.clear()).model_dump()
