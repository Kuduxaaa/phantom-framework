"""
Payload import and export tools.

Imports take text with a separator (escape sequences such as \\r\\n, \\t
and \\0 are accepted for a custom delimiter), CSV or JSON, and can be
previewed without saving. Exports return the collection as TXT, JSON or
CSV text, with item values redacted by the MCP policy exactly as in
payload_items_list.
"""

from typing import Annotated, Any, Dict, Literal, Optional, Union

from pydantic import Field

from app.core.agents.permissions import Action, Resource
from app.core.payloads import ExportFormat, ImportFormat, SeparatorName
from app.core.payloads.limits import MAX_PREVIEW_ITEMS
from app.mcp.disclosure import RevealSecrets
from app.mcp.toolkit import Toolkit
from app.mcp.tools.payload_params import CollectionId, PayloadText, optional, refuse_masked
from app.schemas.payloads import ImportPreviewRequest, ImportTarget


Format = Annotated[ImportFormat, Field(description='txt (split by separator), csv (one column) or json (array).')]

Separator = Annotated[Optional[SeparatorName], Field(description=(
    'txt: item separator (default newline); csv: field delimiter (default comma). "custom" uses delimiter.'
))]

Delimiter = Annotated[str, Field(description='Custom separator with escapes: \\n \\r \\t \\0 \\\\ \\xHH \\uHHHH.')]

Column = Annotated[Union[int, str, None], Field(description='CSV column index or header name (default first).')]

Option = Annotated[bool, Field(description='Off by default: values are kept exactly as read.')]

EXPORT_CHARS = 200_000


def request_fields(
    content:    str,
    format:     str,
    separator:  Optional[str],
    delimiter:  Optional[str],
    csv_column: Any,
    csv_header: bool,
    trim:       bool,
    drop_empty: bool,
    dedupe:     bool,
) -> Dict[str, Any]:
    """
    The import request fields shared by preview and import.
    """

    return {
        **optional(separator=separator, delimiter=delimiter, csv_column=csv_column),
        'content':    content,
        'format':     format,
        'csv_header': csv_header,
        'trim':       trim,
        'drop_empty': drop_empty,
        'dedupe':     dedupe,
        'origin':     'manual',
    }


def register(toolkit: Toolkit) -> None:
    """
    Register the payload import and export tools.

    Args:
        toolkit: Tool registry bound to the runtime.
    """

    @toolkit.tool('payload_import_preview', requires=(Resource.PAYLOADS, Action.READ), read_only=True)
    async def payload_import_preview(
        content:       PayloadText,
        format:        Format = 'txt',
        separator:     Separator = None,
        delimiter:     Delimiter = None,
        csv_column:    Column = None,
        csv_header:    Annotated[bool, Field(description='The first CSV row is a header.')] = False,
        trim:          Option = False,
        drop_empty:    Option = False,
        dedupe:        Option = False,
        collection_id: Annotated[Optional[int], Field(description='Also count values this collection already holds.')] = None,
        preview_items: Annotated[int, Field(ge=1, le=MAX_PREVIEW_ITEMS, description='Values to return.')] = 20,
    ) -> Dict[str, Any]:
        """
        Parse content as an import would, without saving anything.

        Returns:
            {format, encoding, bytes, parsed, count, empties, duplicates,
            existing_duplicates, trimmed, too_long, items, truncated, fits}.
        """

        payload = ImportPreviewRequest.model_validate({
            **request_fields(content, format, separator, delimiter, csv_column, csv_header, trim, drop_empty, dedupe),
            **optional(collection_id=collection_id),
            'preview_items': preview_items,
        })

        async with toolkit.services() as services:
            return await services.payloads.imports.preview(payload)

    @toolkit.tool('payload_import', requires=(Resource.PAYLOADS, Action.CREATE))
    async def payload_import(
        collection_id: CollectionId,
        content:       PayloadText,
        format:        Format = 'txt',
        separator:     Separator = None,
        delimiter:     Delimiter = None,
        csv_column:    Column = None,
        csv_header:    Annotated[bool, Field(description='The first CSV row is a header.')] = False,
        trim:          Option = False,
        drop_empty:    Option = False,
        dedupe:        Annotated[bool, Field(description='Skip repeated values and values the collection holds.')] = False,
        mode:          Annotated[Literal['append', 'replace'], Field(description='Append, or replace every item.')] = 'append',
    ) -> Dict[str, Any]:
        """
        Import content into a collection in one transaction; the agent is recorded as author.

        Returns:
            {imported, skipped_empty, skipped_duplicates, replaced, encoding, collection}.
        """

        payload = ImportTarget.model_validate({
            **request_fields(content, format, separator, delimiter, csv_column, csv_header, trim, drop_empty, dedupe),
            'mode': mode,
        })

        refuse_masked([content])

        async with toolkit.services() as services:
            return await services.payloads.imports.run(collection_id, payload)

    @toolkit.tool('payload_export', requires=(Resource.PAYLOADS, Action.EXPORT), read_only=True)
    async def payload_export(
        collection_id:  CollectionId,
        format:         Annotated[ExportFormat, Field(description='txt, json or csv.')] = 'txt',
        separator:      Annotated[SeparatorName, Field(description='txt separator.')] = 'newline',
        delimiter:      Delimiter = None,
        max_chars:      Annotated[int, Field(ge=1, le=2_000_000, description='Cut the text after this many characters.')] = EXPORT_CHARS,
        reveal_secrets: RevealSecrets = None,
    ) -> Dict[str, Any]:
        """
        Export a collection as text. Long exports are cut at max_chars and flagged `clipped`.

        Returns:
            {format, filename, item_count, content, clipped, redacted}.
        """

        disclosure = await toolkit.disclosure(reveal_secrets)
        parts = []
        length = 0
        clipped = False

        async with toolkit.services() as services:
            export = await services.payloads.exports.export(
                collection_id, format, separator, delimiter, view=disclosure.payload_items,
            )

            async for chunk in export.chunks:
                parts.append(chunk)
                length += len(chunk)

                if length > max_chars:
                    clipped = True

                    break

        return {
            'format':     export.format,
            'filename':   export.filename,
            'item_count': export.collection.item_count,
            'content':    ''.join(parts)[:max_chars],
            'clipped':    clipped,
            **disclosure.marker,
        }
