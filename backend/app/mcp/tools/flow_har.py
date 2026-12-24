"""
HAR export and import tools.

An export is a bounded HAR document returned in the tool result. It is
redacted by the MCP policy, never by the export policy: the export
policy decides what the user downloads, the MCP policy what an agent
reads. An import takes the HAR text and records the agent as its actor.
"""

from typing import Annotated, Any, Dict, List, Optional

from pydantic import Field

from app.core.agents.permissions import Action, Resource
from app.core.annotations.limits import MAX_QUERY_HOSTS, MAX_QUERY_METHODS, MAX_QUERY_TAGS
from app.core.har.limits import MAX_HAR_BYTES, MAX_MCP_EXPORT_ENTRIES, MCP_BODY_BYTES, MCP_BODY_BYTES_MAX
from app.core.redaction import redact_url
from app.mcp.disclosure import RevealSecrets
from app.mcp.toolkit import Toolkit
from app.mcp.tools.params import VaultId
from app.repositories import FlowFilter
from app.schemas.annotations.view_query import Host, Method, StatusClass
from app.services.har import HarImportOptions, HarOptions


HarText = Annotated[str, Field(description='The HAR file as JSON text.', max_length=MAX_HAR_BYTES)]

MAX_TOOL_PREVIEW = 50


def register(toolkit: Toolkit) -> None:
    """
    Register the HAR tools.

    Args:
        toolkit: Tool registry bound to the runtime.
    """

    @toolkit.tool('flow_export_har', requires=(Resource.HTTP_EVIDENCE, Action.EXPORT), read_only=True)
    async def flow_export_har(
        vault_id:       VaultId,
        ids:            Annotated[Optional[List[int]], Field(description='Export these flows (ids of other workspaces are ignored).', max_length=MAX_MCP_EXPORT_ENTRIES)] = None,
        in_scope:       Annotated[Optional[bool], Field(description='Only in-scope (true) or out-of-scope (false) flows.')] = None,
        hosts:          Annotated[Optional[List[Host]], Field(description='Any of these exact hosts.', max_length=MAX_QUERY_HOSTS)] = None,
        methods:        Annotated[Optional[List[Method]], Field(description='Any of these methods.', max_length=MAX_QUERY_METHODS)] = None,
        status_classes: Annotated[Optional[List[StatusClass]], Field(description='Any of these status classes (1-5).', max_length=5)] = None,
        search:         Annotated[Optional[str], Field(description='Substring of host or path.', max_length=255)] = None,
        tag:            Annotated[Optional[List[int]], Field(description='Flows carrying any of these tag ids.', max_length=MAX_QUERY_TAGS)] = None,
        bookmarked:     Annotated[Optional[bool], Field(description='Only bookmarked (true) or not bookmarked (false) flows.')] = None,
        view_id:        Annotated[Optional[int], Field(description='Saved history view whose query must also hold.')] = None,
        limit:          Annotated[int, Field(ge=1, le=MAX_MCP_EXPORT_ENTRIES, description='Newest matching flows to export.')] = 20,
        decoded:        Annotated[bool, Field(description='Remove content codings from bodies (HAR convention).')] = True,
        max_body_bytes: Annotated[int, Field(ge=0, le=MCP_BODY_BYTES_MAX, description='Bytes kept of each body; longer bodies are clipped and flagged.')] = MCP_BODY_BYTES,
        reveal_secrets: RevealSecrets = None,
    ) -> Dict[str, Any]:
        """
        The newest matching flows as a HAR 1.2 document, oldest first.

        Filters work as in flow_list. Bodies are text, or base64 with
        `encoding: "base64"`; each keeps at most max_body_bytes, and
        `_phantom.clipped` / `comment` say when a body is incomplete.
        `log._phantom.more` is true when more flows match than `limit`.
        Credentials are masked by the MCP redaction policy (`redacted`).

        Returns:
            {har: {log: {version, creator, _phantom, entries}}, redacted}.
        """

        disclosure = await toolkit.disclosure(reveal_secrets)

        criteria = FlowFilter(
            in_scope       = in_scope,
            hosts          = hosts or [],
            methods        = methods or [],
            status_classes = status_classes or [],
            search         = search,
            tag_ids        = tag or [],
            bookmarked     = bookmarked,
            view_id        = view_id,
            ids            = ids or [],
            limit          = limit,
        )

        options = HarOptions(redact=not disclosure.reveal, decoded=decoded, clip=max_body_bytes)

        async with toolkit.services() as services:
            har = await services.har_exports.document(vault_id, criteria, options)

        return {'har': har, **disclosure.marker}

    @toolkit.tool('flow_import_har', requires=(Resource.HTTP_EVIDENCE, Action.CREATE))
    async def flow_import_har(
        vault_id:      VaultId,
        content:       HarText,
        dry_run:       Annotated[bool, Field(description='Check and count only; store nothing.')] = False,
        in_scope_only: Annotated[bool, Field(description='Import only entries in the workspace scope.')] = False,
        preview:       Annotated[int, Field(ge=0, le=MAX_TOOL_PREVIEW, description='Entry summaries to return.')] = 10,
    ) -> Dict[str, Any]:
        """
        Import a HAR file into the vault's HTTP history (source "import").

        Invalid entries are skipped with a reason; nothing in the file is
        sent anywhere. Run with dry_run first to see counts, hosts and
        scope. Flows keep their original times; in_scope follows the
        vault scope now. Preview URLs are masked by the MCP policy.

        Returns:
            {dry_run, entries, valid, skipped, skip_reasons, skipped_entries,
            in_scope, out_of_scope, imported, hosts, bytes, body_bytes,
            truncated_bodies, redacted_source, creator, batch, preview,
            redacted}.
        """

        disclosure = await toolkit.disclosure()
        options = HarImportOptions(dry_run=dry_run, in_scope_only=in_scope_only, preview=preview)

        async with toolkit.services() as services:
            result = await services.har_imports.run(vault_id, content.encode('utf-8', errors='surrogatepass'), options)

        record = result.model_dump(mode='json')

        if not disclosure.reveal:
            record['preview'] = [{**item, 'url': redact_url(item['url'])} for item in record['preview']]

        return {**record, **disclosure.marker}
