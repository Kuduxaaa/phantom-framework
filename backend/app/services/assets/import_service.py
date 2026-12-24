"""
Inventory imports: CSV, JSON and OpenAPI / Swagger, with a dry run.

A dry run parses and previews what would be created and what already
exists, and saves nothing. Applying writes every asset with its implied
parents (host, domain, service) through the same writer as a sync, as
`import` observations whose source is the file's SHA-256, so
re-importing the same file adds nothing. Imported assets are `accepted` unless the request says
`discovered`; agents may only dry-run.
"""

import hashlib

from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

from app.core.assets.imports.records import parse_dns, parse_graphql, parse_nmap
from app.core.assets.drafts import Evidence
from app.core.assets.imports.inventory import ParsedImport, parse_csv, parse_json
from app.core.assets.imports.openapi import parse_openapi
from app.core.assets.limits import IMPORT_PREVIEW_ROWS, MAX_CUSTOM_FIELDS
from app.core.assets.structure import with_parents
from app.core.assets.types import ReviewState, SourceKind
from app.core.exceptions import InvalidValueError
from app.schemas.assets import ImportPreviewRow, ImportRequest, ImportResult
from app.services.assets.access import AssetAccess, current_actor
from app.services.assets.inventory_service import user_only
from app.services.assets.records import Source
from app.services.assets.writer import AssetWriter


class AssetImportService(AssetAccess):
    """
    Parse, preview and apply inventory imports.
    """

    def parse(self, payload: ImportRequest) -> Tuple[List[Tuple[Optional[int], Evidence, Dict[str, str]]], ParsedImport, Optional[Dict[str, Any]]]:
        """
        (row, evidence, custom fields) items, the parse report and the
        described API, from a request.

        Raises:
            InvalidValueError: The file cannot be read as its format.
        """

        try:
            if payload.format == 'graphql':
                evidence, api_asset, operations = parse_graphql(payload.content, payload.base_url)
                count = sum(len(names) for names in operations.values())

                return [(None, evidence, {})], ParsedImport(total=1), {'value': api_asset.value, 'version': None, 'endpoints': 1, 'operations': count}

            if payload.format in ('dns', 'nmap'):
                items, report = (parse_dns if payload.format == 'dns' else parse_nmap)(payload.content)

                return items, report, None

            if payload.format == 'openapi':
                parsed_api = parse_openapi(payload.content, payload.base_url)
                report = ParsedImport(total=len(parsed_api.endpoints))
                api = {'value': parsed_api.api.value, 'version': parsed_api.version, 'endpoints': len(parsed_api.endpoints)}

                return [(None, parsed_api.evidence, {})], report, api

            report = parse_csv(payload.content) if payload.format == 'csv' else parse_json(payload.content)

        except ValueError as error:
            raise InvalidValueError(str(error), details={'field': 'content', 'format': payload.format}) from error

        return [(row.number, with_parents(row.draft), row.custom_fields) for row in report.rows], report, None

    async def run(self, payload: ImportRequest) -> ImportResult:
        """
        Dry-run or apply an import.

        Raises:
            NotFoundError: The workspace does not exist.
            InvalidValueError: The file cannot be read.
            PermissionDeniedError: An agent tried to apply an import.
        """

        workspace = await self.workspace()

        if not payload.dry_run:
            user_only('Applying an import')

        items, report, api = self.parse(payload)
        merged = Evidence()

        for _row, evidence, _fields in items:
            merged.merge(evidence)

        existing = await self.assets.by_identities([(draft.type.value, draft.key) for draft in merged.assets])
        rows = {id(evidence.assets[0]): row for row, evidence, _fields in items if evidence.assets}

        preview = [
            ImportPreviewRow(row=rows.get(id(draft)), type=draft.type.value, value=draft.value, key=draft.key, exists=(draft.type.value, draft.key) in existing)
            for draft in merged.assets[:IMPORT_PREVIEW_ROWS]
        ]

        result = ImportResult(
            dry_run     = payload.dry_run,
            format      = payload.format,
            rows        = report.total,
            valid       = len(report.rows) if payload.format in ('csv', 'json') else (len(items) if payload.format in ('dns', 'nmap') else report.total),
            assets      = len(merged.assets),
            existing    = sum(1 for draft in merged.assets if (draft.type.value, draft.key) in existing),
            relations   = len(merged.relations),
            errors      = report.errors,
            error_count = report.error_count,
            preview     = preview,
            api         = api,
        )

        if payload.dry_run:
            return result

        return await self.apply(workspace.scope, payload, items, result)

    async def apply(self, policy: Any, payload: ImportRequest, items: List, result: ImportResult) -> ImportResult:
        """
        Write the parsed items as one import batch.
        """

        batch = f'import:{hashlib.sha256(payload.content.encode("utf-8")).hexdigest()[:32]}'
        review = ReviewState(payload.review or 'accepted')
        writer = AssetWriter(self.session, policy, actor=current_actor(), review=review)
        source = Source(SourceKind.IMPORT, batch, None, datetime.now(timezone.utc))
        stats = await writer.write([(source, evidence) for _row, evidence, _fields in items])

        for _row, evidence, fields in items:
            asset = writer.resolved.get(evidence.assets[0].identity) if evidence.assets and fields else None

            if asset is not None:
                combined = {**(asset.custom_fields or {}), **fields}
                asset.custom_fields = dict(list(combined.items())[:MAX_CUSTOM_FIELDS])

        await self.commit()
        await self.changed('imported', sorted(stats.created_ids))

        result.created = len(stats.created_ids)
        result.batch = batch

        return result
