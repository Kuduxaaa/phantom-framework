"""
Finding endpoints.
"""

import asyncio

from typing import Annotated, List, Optional

from fastapi import APIRouter, File, Query, Request, Response, UploadFile, status

from app.api.deps import Assets, ContainerDep, Findings, Proxy, SessionDep
from app.core.exceptions import InvalidValueError
from app.models import FindingStatus, Severity
from app.repositories import FindingFilter
from app.schemas.report_drafts import DraftHandoff, DraftRead, DraftUpdate
from app.services.report_drafts import ReportDraftService
from app.api.v1.settings import refuse_agent_transport
from app.schemas.finding import DuplicateGroup, FindingBatch, FindingBatchResult, FindingCreate, FindingEventRead, FindingMerge, FindingRead, FindingRequestLink, FindingRequestRead, FindingUpdate, RiskAcceptance
from app.config import settings
from app.schemas.finding_transfer import ExportFormat, ExportReview, FindingImport, FindingImportResult
from app.services.finding_duplicates import FindingDuplicateService
from app.services.finding_requests import FindingRequestService
from app.services.finding_retest import FindingRetestService, RetestResult
from app.services.finding_transfer import FindingTransferService
from app.services.cve_enrichment import CveEnrichmentService
from app.services.cve_library import CveLibrary
from app.services.finding_bundle import FindingBundleService
from app.services.regression_gate import GateResult, RegressionGate


MAX_SOURCE = 30 * 1_048_576


router = APIRouter(prefix='/findings', tags=['findings'])


@router.get('', response_model=List[FindingRead])
async def list_findings(
    findings:  Findings,
    severity:  List[Severity] = Query(default_factory=list),
    state:     List[FindingStatus] = Query(default_factory=list, alias='status'),
    target_id: Optional[int] = None,
    search:    Optional[str] = Query(default=None, max_length=255),
    assignee:  Optional[str] = Query(default=None, max_length=80),
    overdue:   bool = False,
) -> List[FindingRead]:
    """
    List findings, most severe first; `assignee=-` lists the unassigned
    ones, `overdue=true` the open ones past their remediation due date
    without a risk acceptance in force.
    """

    criteria = FindingFilter(
        severities = severity,
        statuses   = state,
        target_id  = target_id,
        search     = search,
        assignee   = assignee,
        overdue    = overdue,
    )

    return await findings.list(criteria)


@router.post('', response_model=FindingRead, status_code=status.HTTP_201_CREATED)
async def create_finding(payload: FindingCreate, findings: Findings) -> FindingRead:
    """
    Record a finding manually.
    """

    return await findings.create(payload)


@router.post('/batch', response_model=FindingBatchResult)
async def batch_findings(payload: FindingBatch, findings: Findings) -> FindingBatchResult:
    """
    Set one status or severity on up to 500 findings of the workspace.
    """

    return FindingBatchResult(updated=await findings.batch(payload))


@router.get('/export')
async def export_findings(
    findings:  Findings,
    format:    ExportFormat = 'json',
    severity:  List[Severity] = Query(default_factory=list),
    state:     List[FindingStatus] = Query(default_factory=list, alias='status'),
    target_id: Optional[int] = None,
    search:    Optional[str] = Query(default=None, max_length=255),
    assignee:  Optional[str] = Query(default=None, max_length=80),
    reveal:    Optional[bool] = None,
    baseline_scan_id: Optional[int] = Query(default=None, ge=1),
) -> Response:
    """
    The filtered findings as JSON, CSV or SARIF 2.1.0 under the export
    redaction policy (`reveal` answers an `ask` policy). For SARIF,
    `baseline_scan_id` marks each result new or unchanged against that
    earlier scan's findings, for a continuous-integration gate.
    """

    criteria = FindingFilter(severities=severity, statuses=state, target_id=target_id, search=search, assignee=assignee)
    export = await FindingTransferService(findings.session, findings.bus).export(criteria, format, reveal, settings.VERSION, baseline_scan_id)

    return Response(
        content    = export.data,
        media_type = export.media_type,
        headers    = {
            'Content-Disposition':    f'attachment; filename="{export.filename}"',
            'X-Content-Type-Options': 'nosniff',
            'Cache-Control':          'no-store',
            'X-Phantom-Redacted':     'true' if export.redacted else 'false',
            'X-Phantom-Entries':      str(export.count),
        },
    )


@router.get('/export/review', response_model=ExportReview)
async def review_export(
    findings:  Findings,
    severity:  List[Severity] = Query(default_factory=list),
    state:     List[FindingStatus] = Query(default_factory=list, alias='status'),
    target_id: Optional[int] = None,
    search:    Optional[str] = Query(default=None, max_length=255),
    assignee:  Optional[str] = Query(default=None, max_length=80),
) -> ExportReview:
    """
    The credentials an export of these findings would carry, by kind and
    field, and what the export policy does with them; nothing is
    exported.
    """

    criteria = FindingFilter(severities=severity, statuses=state, target_id=target_id, search=search, assignee=assignee)

    return await FindingTransferService(findings.session, findings.bus).review(criteria)


@router.post('/import', response_model=FindingImportResult)
async def import_findings(payload: FindingImport, findings: Findings) -> FindingImportResult:
    """
    Import findings from JSON, CSV or SARIF; `dry_run` (default true)
    previews without saving. Targets are never created.
    """

    return await FindingTransferService(findings.session, findings.bus).run(payload)


@router.post('/source', response_model=FindingImportResult)
async def check_source(
    findings:  Findings,
    file:      Annotated[UploadFile, File(description='The project as a zip, at most 30 MiB.')],
    target_id: int = Query(description='The target the code belongs to.'),
    dry_run:   bool = True,
) -> FindingImportResult:
    """
    Check a project's source code for credentials left in it and for
    packages with known vulnerabilities; `dry_run` previews without
    saving. The archive is not kept, and only package names and versions
    leave this machine (OSV.dev).
    """

    data = await file.read(MAX_SOURCE + 1)

    if len(data) > MAX_SOURCE:
        raise InvalidValueError('The archive is larger than 30 MiB; leave out what is not source code', details={'field': 'file'})

    return await FindingTransferService(findings.session, findings.bus).source(data, target_id, dry_run)


@router.post('/versions', response_model=FindingImportResult)
async def check_versions(
    findings:  Findings,
    assets:    Assets,
    container: ContainerDep,
    target_id: int = Query(description='The target whose software is checked.'),
    dry_run:   bool = True,
) -> FindingImportResult:
    """
    Compare the software versions seen on a target with the known
    vulnerabilities in NVD; `dry_run` previews without saving. Nothing is
    sent to the target, and NVD is told only product names.
    """

    library = CveLibrary(container.settings.INTEL_DIR)

    return await FindingTransferService(findings.session, findings.bus).versions(target_id, dry_run, assets.sync, library)


@router.get('/duplicates', response_model=List[DuplicateGroup])
async def finding_duplicates(findings: Findings) -> List[DuplicateGroup]:
    """
    Groups of findings that look like duplicates (same target, source,
    URL and parameter) and are not merged yet. Nothing is merged
    automatically.
    """

    return await FindingDuplicateService(findings.session, findings.bus).groups()


@router.get('/gate', response_model=GateResult)
async def regression_gate(
    findings:          Findings,
    container:         ContainerDep,
    fail_on:           Optional[Severity] = Query(default=None, description='Fail on open findings at this severity or above.'),
    fail_on_overdue:   bool = False,
    fail_on_exploited: bool = Query(default=False, description='Fail on open findings whose CVE is known to be exploited; needs the local CVE library.'),
) -> GateResult:
    """
    Whether a pipeline may ship: no reopened finding, nothing open at or
    above `fail_on`, nothing overdue when `fail_on_overdue` and no known
    exploited CVE when `fail_on_exploited`. Accepted
    risks, suspected and closed findings never fail it.
    """

    exploited = await asyncio.to_thread(CveLibrary(container.settings.INTEL_DIR).exploited) if fail_on_exploited else frozenset()

    return await RegressionGate(findings.session, findings.bus).check(fail_on, fail_on_overdue, exploited)


@router.get('/{finding_id}', response_model=FindingRead)
async def get_finding(finding_id: int, findings: Findings) -> FindingRead:
    """
    Get one finding.
    """

    return findings.serialize(await findings.get(finding_id))


@router.post('/{finding_id}/merge', response_model=FindingRead)
async def merge_finding(finding_id: int, payload: FindingMerge, findings: Findings) -> FindingRead:
    """
    Mark the finding as a duplicate of `into_id`.
    """

    return await FindingDuplicateService(findings.session, findings.bus).merge(finding_id, payload.into_id)


@router.post('/{finding_id}/split', response_model=FindingRead)
async def split_finding(finding_id: int, findings: Findings) -> FindingRead:
    """
    Take the finding out of its duplicate group, back to its status
    before the merge.
    """

    return await FindingDuplicateService(findings.session, findings.bus).split(finding_id)


@router.get('/{finding_id}/requests', response_model=List[FindingRequestRead])
async def finding_requests(finding_id: int, findings: Findings) -> List[FindingRequestRead]:
    """
    The requests linked to the finding as evidence, oldest link first.
    """

    return await FindingRequestService(findings.session, findings.bus).requests(finding_id)


@router.post('/{finding_id}/requests', response_model=List[FindingRequestRead])
async def link_finding_request(finding_id: int, payload: FindingRequestLink, findings: Findings) -> List[FindingRequestRead]:
    """
    Link a request of the workspace to the finding; again updates the note.
    """

    return await FindingRequestService(findings.session, findings.bus).link(finding_id, payload.flow_id, payload.note)


@router.delete('/{finding_id}/requests/{flow_id}', response_model=List[FindingRequestRead])
async def unlink_finding_request(finding_id: int, flow_id: int, findings: Findings) -> List[FindingRequestRead]:
    """
    Unlink a request from the finding; the request stays in the history.
    """

    return await FindingRequestService(findings.session, findings.bus).unlink(finding_id, flow_id)


@router.post('/{finding_id}/retest', response_model=RetestResult)
async def retest_finding(finding_id: int, findings: Findings, proxy: Proxy) -> RetestResult:
    """
    Send the finding's recorded request again and compare the answer.
    """

    return await FindingRetestService(findings.session, findings.bus).retest(finding_id, proxy)


@router.get('/{finding_id}/bundle')
async def finding_bundle(finding_id: int, findings: Findings, reveal: Optional[bool] = None) -> Response:
    """
    The finding and its evidence (linked requests as HAR, captions,
    attached file list, manifest of SHA-256 digests) as a ZIP, under the
    export redaction policy.
    """

    bundle = await FindingBundleService(findings.session, findings.bus).bundle(finding_id, reveal)

    return Response(
        content    = bundle.data,
        media_type = 'application/zip',
        headers    = {
            'Content-Disposition':    f'attachment; filename="{bundle.filename}"',
            'X-Content-Type-Options': 'nosniff',
            'Cache-Control':          'no-store',
            'X-Phantom-Redacted':     'true' if bundle.redacted else 'false',
            'X-Phantom-Entries':      str(bundle.requests),
        },
    )


@router.get('/{finding_id}/cve')
async def finding_cve(finding_id: int, session: SessionDep, container: ContainerDep, refresh: bool = Query(default=False)) -> dict:
    """
    NVD CVSS, EPSS and CISA KEV data of the CVE the finding names, cached
    for a day; shown beside the finding's own score, never replacing it.
    """

    return await CveEnrichmentService(session, container.bus, getattr(container, 'cve_transport', None), CveLibrary(container.settings.INTEL_DIR)).enrichment(finding_id, refresh)


@router.get('/{finding_id}/history', response_model=List[FindingEventRead])
async def finding_history(finding_id: int, findings: Findings) -> List[FindingEventRead]:
    """
    The finding's changes of status, severity, CVSS and severity
    rationale, with who made them, oldest first.
    """

    return await findings.history(finding_id)


@router.patch('/{finding_id}', response_model=FindingRead)
async def update_finding(finding_id: int, payload: FindingUpdate, findings: Findings) -> FindingRead:
    """
    Triage or edit a finding.
    """

    return await findings.update(finding_id, payload)


@router.delete('/{finding_id}', status_code=status.HTTP_204_NO_CONTENT)
async def delete_finding(finding_id: int, findings: Findings) -> None:
    """
    Delete a finding.
    """

    await findings.delete(finding_id)


@router.get('/{finding_id}/report-draft', response_model=DraftRead)
async def report_draft(finding_id: int, findings: Findings) -> DraftRead:
    """
    The finding's platform report draft (prepared from the finding the
    first time) with its readiness checks, Markdown and submission page.
    """

    return await ReportDraftService(findings.session, findings.bus).get(finding_id)


@router.patch('/{finding_id}/report-draft', response_model=DraftRead)
async def update_report_draft(finding_id: int, payload: DraftUpdate, findings: Findings) -> DraftRead:
    """
    Change the draft's fields.
    """

    return await ReportDraftService(findings.session, findings.bus).update(finding_id, payload)


@router.post('/{finding_id}/report-draft/hand-off', response_model=DraftRead)
async def hand_off_report_draft(finding_id: int, payload: DraftHandoff, request: Request, findings: Findings) -> DraftRead:
    """
    Record that you submitted the report on the platform yourself (user
    only; nothing is sent).
    """

    refuse_agent_transport(request, 'findings', 'Handing off a report')

    return await ReportDraftService(findings.session, findings.bus).hand_off(finding_id, payload)


@router.post('/{finding_id}/risk-acceptance', response_model=FindingRead)
async def accept_risk(finding_id: int, payload: RiskAcceptance, request: Request, findings: Findings) -> FindingRead:
    """
    Accept a finding's risk until a date within a year, with the reason
    and who approved it (user only; recorded in its history). An open
    finding under an acceptance in force is not overdue.
    """

    refuse_agent_transport(request, 'risk_acceptance', 'Risk acceptances')

    return await findings.accept_risk(finding_id, payload)


@router.delete('/{finding_id}/risk-acceptance', response_model=FindingRead)
async def revoke_risk(finding_id: int, request: Request, findings: Findings) -> FindingRead:
    """
    End a risk acceptance now (user only; recorded in its history).
    """

    refuse_agent_transport(request, 'risk_acceptance', 'Risk acceptances')

    return await findings.revoke_risk(finding_id)

