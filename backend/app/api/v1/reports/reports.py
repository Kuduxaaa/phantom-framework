"""
Report endpoints: templates, list, create from a template and chosen
findings, read, change, status and delete.
"""

from typing import List

from fastapi import APIRouter, Response, status as http

from app.api.deps import Reports
from app.schemas.reports import ReportCreate, ReportRead, ReportSummary, ReportUpdate, StatusChange, TemplateRead


router = APIRouter(prefix='/reports', tags=['reports'])


@router.get('/templates', response_model=List[TemplateRead])
async def list_templates(reports: Reports) -> List[TemplateRead]:
    """
    The built-in report templates with their sections and starter text.
    """

    await reports.reports.workspace()

    return reports.reports.templates()


@router.get('', response_model=List[ReportSummary])
async def list_reports(reports: Reports) -> List[ReportSummary]:
    """
    The workspace's reports without sections, most recently changed first.
    """

    return await reports.reports.list()


@router.post('', response_model=ReportRead, status_code=http.HTTP_201_CREATED)
async def create_report(payload: ReportCreate, reports: Reports) -> ReportRead:
    """
    Create a report from a template, explicitly chosen findings (one
    section each, most severe first), their evidence requests and notes
    to embed. Announces `report.updated` (created).
    """

    return await reports.reports.create(payload)


@router.get('/{report_id}', response_model=ReportRead)
async def get_report(report_id: int, reports: Reports) -> ReportRead:
    """
    One report with its sections, their references resolved and each
    finding section's live finding.
    """

    return await reports.reports.get(report_id)


@router.patch('/{report_id}', response_model=ReportRead)
async def update_report(report_id: int, payload: ReportUpdate, reports: Reports) -> ReportRead:
    """
    Change title, default view, branding or details; `409` while final.
    """

    return await reports.reports.update(report_id, payload)


@router.post('/{report_id}/status', response_model=ReportRead)
async def change_status(report_id: int, payload: StatusChange, reports: Reports) -> ReportRead:
    """
    Move through review: draft → in_review → final, back to draft.
    Finalising validates (`409` with the errors unless `force`), stores a
    snapshot and locks the report; draft reopens it.
    """

    return await reports.review.move(report_id, payload)


@router.delete('/{report_id}', status_code=http.HTTP_204_NO_CONTENT)
async def delete_report(report_id: int, reports: Reports) -> Response:
    """
    Delete a report with its sections, comments and snapshots. Announces
    `report.deleted`.
    """

    await reports.reports.delete(report_id)

    return Response(status_code=http.HTTP_204_NO_CONTENT)
