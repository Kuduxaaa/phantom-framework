"""
Validation, preview and export endpoints.

Exports are downloads under the export redaction policy. `X-Phantom-
Redacted` says whether credentials were masked and `X-Phantom-Checksum`
is the SHA-256 of the file. An HTML export is a standalone page whose
Content-Security-Policy allows no script; PDF is that page printed by
the browser.
"""

import os

from typing import Optional
from urllib.parse import quote

from fastapi import APIRouter, Query, Request, Response

from app.api.deps import ContainerDep, Reports, SessionDep
from app.api.v1.plugins import user_only as plugins_user_only
from app.core.reports.kinds import RenderFormat, ReportView
from app.schemas.reports import RenderRead, ValidationRead
from app.services.plugins import PluginCalls
from app.services.reports import ReportExport
from app.services.reports.render_service import PluginFormat


router = APIRouter(prefix='/reports/{report_id}', tags=['reports'])


def download(export: ReportExport) -> Response:
    """
    The HTTP response of an export; the file name in ASCII and UTF-8.
    """

    stem, extension = os.path.splitext(export.filename)
    ascii_stem = stem.encode('ascii', 'ignore').decode('ascii').strip('-') or 'report'

    return Response(
        content    = export.data,
        media_type = export.media_type,
        headers    = {
            'Content-Disposition':     f'attachment; filename="{ascii_stem}{extension}"; filename*=UTF-8\'\'{quote(export.filename)}',
            'X-Content-Type-Options':  'nosniff',
            'Content-Security-Policy': "default-src 'none'; style-src 'unsafe-inline'; img-src data:",
            'Cache-Control':           'no-store',
            'X-Phantom-Redacted':      'true' if export.redacted else 'false',
            'X-Phantom-Checksum':      export.checksum,
        },
    )


def plugin_format_of(request: Request, plugin: Optional[str], format_id: Optional[str], session: SessionDep, container: ContainerDep) -> Optional[PluginFormat]:
    """
    The plugin format chosen with `plugin` and `plugin_format`, if any;
    plugins are the user's, so an agent transport is refused.
    """

    if not plugin:
        return None

    plugins_user_only(request)

    return PluginFormat(PluginCalls(session, container.settings.PLUGINS_DIR), plugin, format_id or '')


@router.get('/validate', response_model=ValidationRead)
async def validate_report(report_id: int, reports: Reports) -> ValidationRead:
    """
    Blocking errors and warnings: required sections, metadata, findings,
    broken references and evidence, credentials in the text, open
    comments.
    """

    return await reports.renders.validate(report_id)


@router.get('/render', response_model=RenderRead)
async def render_report(
    report_id: int,
    reports:   Reports,
    format:    RenderFormat = RenderFormat.MARKDOWN,
    view:      Optional[ReportView] = None,
) -> RenderRead:
    """
    Preview the live report as Markdown or HTML, in the report's default
    view unless `view` is given. Returned as JSON text, as written; show
    HTML only in a sandboxed frame.
    """

    return await reports.renders.preview(report_id, format, view)


@router.get('/export')
async def export_report(
    request:       Request,
    report_id:     int,
    reports:       Reports,
    session:       SessionDep,
    container:     ContainerDep,
    format:        RenderFormat = RenderFormat.MARKDOWN,
    view:          Optional[ReportView] = None,
    reveal:        Optional[bool] = None,
    force:         bool = False,
    plugin:        Optional[str] = Query(default=None, max_length=60),
    plugin_format: Optional[str] = Query(default=None, max_length=40),
) -> Response:
    """
    Download the live report. Validated first: `409` with the errors
    unless `force=true`. The export policy applies: `ask` needs
    `reveal=true|false` (409 without), `redact` refuses `reveal=true`
    (403). `plugin` and `plugin_format` choose a plugin's report format
    instead of `format` (user only; the plugin gets the masked document).
    """

    chosen = plugin_format_of(request, plugin, plugin_format, session, container)

    return download(await reports.renders.export(report_id, format, view, reveal, force, chosen))


@router.get('/snapshots/{snapshot_id}/export')
async def export_snapshot(
    request:       Request,
    report_id:     int,
    snapshot_id:   int,
    reports:       Reports,
    session:       SessionDep,
    container:     ContainerDep,
    format:        RenderFormat = RenderFormat.MARKDOWN,
    view:          Optional[ReportView] = None,
    reveal:        Optional[bool] = None,
    plugin:        Optional[str] = Query(default=None, max_length=60),
    plugin_format: Optional[str] = Query(default=None, max_length=40),
) -> Response:
    """
    Download a frozen version, rendered from its stored document, under
    the export policy.
    """

    return download(await reports.renders.export_snapshot(report_id, snapshot_id, format, view, reveal, plugin_format_of(request, plugin, plugin_format, session, container)))
