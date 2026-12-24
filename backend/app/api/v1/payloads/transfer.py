"""
Payload import and export endpoints.
"""

from typing import Optional

from fastapi import APIRouter, Query
from fastapi.responses import StreamingResponse

from app.api.deps import Payloads
from app.core.payloads import ExportFormat, SeparatorName
from app.core.payloads.separators import MAX_DELIMITER_LENGTH
from app.schemas.payloads import ImportPreview, ImportPreviewRequest, ImportResult, ImportTarget


def add_routes(router: APIRouter) -> None:
    """
    Register the import and export routes .

    Args:
        router: Router of the tree.
    """

    @router.post('/import/preview', response_model=ImportPreview)
    async def preview_import(payload: ImportPreviewRequest, payloads: Payloads) -> ImportPreview:
        """
        Parse an import without saving: counts, first values, encoding.
        """

        return await payloads.imports.preview(payload)

    @router.post('/collections/{collection_id}/import', response_model=ImportResult)
    async def import_items(collection_id: int, payload: ImportTarget, payloads: Payloads) -> ImportResult:
        """
        Import into a collection, appending or replacing its items.
        """

        return await payloads.imports.run(collection_id, payload)

    @router.get('/collections/{collection_id}/export')
    async def export_collection(
        collection_id: int,
        payloads:      Payloads,
        format:        ExportFormat = 'txt',
        separator:     SeparatorName = 'newline',
        delimiter:     Optional[str] = Query(default=None, max_length=MAX_DELIMITER_LENGTH),
    ) -> StreamingResponse:
        """
        Download a collection as TXT (chosen separator), JSON or CSV.

        Values are exported as stored: a collection is the user's own test
        material, written to be loaded into other tools.
        """

        export = await payloads.exports.export(collection_id, format, separator, delimiter)

        async def body():
            """
            Encode the export chunks.
            """

            async for chunk in export.chunks:
                yield chunk.encode('utf-8')

        return StreamingResponse(
            body(),
            media_type = export.media_type,
            headers    = {
                'Content-Disposition': f'attachment; filename="{export.filename}"',
                'X-Item-Count':        str(export.collection.item_count),
            },
        )
