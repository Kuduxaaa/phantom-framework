"""
Bug bounty accounts and the program directory
(`docs/guides/programs.md`). User only: agent calls are refused.
"""

from typing import Annotated, List, Optional

from fastapi import APIRouter, Depends, Query, Response, status as http

from app.api.deps import ContainerDep, SessionDep
from app.api.v1.connections.guard import UserOnly
from app.schemas.bounty import AccountCreate, AccountRead, AccountUpdate, ExternalReportRead, FindingReportLink, InboxItem, InboxSeen, ProgramDetail, ProgramPage, ReportSyncResult, ProgramRead, ProgramUpdate, ProgramWorkspace, SnapshotRead, SyncResult, VaultFromProgram
from app.schemas.bounty_research import PolicyVersion, ProgramViewCreate, ProgramViewRead, ProgramViewUpdate, SyncRunRead
from app.services.bounty_runs import BountyRunService
from app.schemas.bounty_manual import ManualEngagement, ManualEngagementUpdate
from app.services.bounty_manual import ManualEngagementService
from app.schemas.bounty_insights import AnalyticsRead, DashboardRead, OverviewRow
from app.services.bounty_insights import BountyInsightService
from app.services.bounty_reports import BountyReportService
from app.services.bounty_research import BountyResearchService
from app.services.bounty_service import BountyService
from app.core.exceptions import PhantomError
from app.services.bounty_pictures import ProgramPictureService
from app.services.vault_avatars import VaultAvatarService
from app.utils.logger import logger


router = APIRouter(prefix='/bounty', tags=['bounty'], dependencies=UserOnly)


def bounty_service(session: SessionDep, container: ContainerDep) -> BountyService:
    """
    Provide a BountyService; `container.bounty_transport` replaces the
    network in tests.
    """

    return BountyReportService(session, container.bus, container.settings, transport=getattr(container, 'bounty_transport', None))


Bounty = Depends(bounty_service)


def research_service(session: SessionDep, container: ContainerDep) -> BountyResearchService:
    """
    Provide a BountyResearchService.
    """

    return BountyResearchService(session, container.bus)


BountyResearch = Annotated[BountyResearchService, Depends(research_service)]


@router.get('/accounts', response_model=List[AccountRead])
async def list_accounts(bounty: BountyReportService = Bounty) -> List[AccountRead]:
    """
    Connected researcher accounts, without tokens.
    """

    return await bounty.accounts()


@router.post('/accounts', response_model=AccountRead, status_code=http.HTTP_201_CREATED)
async def connect_account(payload: AccountCreate, bounty: BountyReportService = Bounty) -> AccountRead:
    """
    Check the API credentials with the provider and keep them encrypted.
    """

    return await bounty.connect(payload)


@router.patch('/accounts/{account_id}', response_model=AccountRead)
async def update_account(account_id: int, payload: AccountUpdate, bounty: BountyReportService = Bounty) -> AccountRead:
    """
    Rename an account or replace its token (checked first).
    """

    return await bounty.update_account(account_id, payload)


@router.post('/accounts/{account_id}/check', response_model=AccountRead)
async def check_account(account_id: int, bounty: BountyReportService = Bounty) -> AccountRead:
    """
    Check the stored credentials again.
    """

    return await bounty.check(account_id)


@router.post('/accounts/{account_id}/sync', response_model=SyncResult)
async def sync_account(account_id: int, bounty: BountyReportService = Bounty) -> SyncResult:
    """
    Read the programs the account can see (read-only).
    """

    return await bounty.sync(account_id)


@router.delete('/accounts/{account_id}', status_code=http.HTTP_204_NO_CONTENT)
async def disconnect_account(account_id: int, bounty: BountyReportService = Bounty) -> Response:
    """
    Forget the account, its token, programs and snapshots; vaults stay.
    """

    await bounty.disconnect(account_id)

    return Response(status_code=http.HTTP_204_NO_CONTENT)


@router.get('/inbox', response_model=List[InboxItem])
async def scope_inbox(bounty: BountyReportService = Bounty) -> List[InboxItem]:
    """
    Scope changes not marked seen, newest first.
    """

    return await bounty.inbox()


@router.post('/inbox/seen')
async def mark_seen(payload: InboxSeen, bounty: BountyReportService = Bounty) -> dict:
    """
    Mark scope changes seen.
    """

    return {'seen': await bounty.mark_seen(payload.snapshot_ids)}


@router.get('/directory', response_model=ProgramPage)
async def directory(
    bounty:      BountyReportService = Bounty,
    search:      Optional[str] = Query(default=None, max_length=120),
    submissions: Optional[str] = Query(default=None, pattern='^(open|paused|closed|unknown)$'),
    bounties:    Optional[bool] = None,
    watched:     Optional[bool] = None,
    account_id:  Optional[int] = None,
    visibility:  Optional[str] = Query(default=None, pattern='^(public|private|invited|unknown)$'),
    listed:      Optional[bool] = None,
    vault:       Optional[bool] = None,
    reported:    Optional[bool] = None,
    flags:       List[str] = Query(default=[], max_length=4),
    sort:        str = Query(default='name', pattern='^(name|started|reports|earned|scope|synced)$'),
    order:       str = Query(default='asc', pattern='^(asc|desc)$'),
    limit:       int = Query(default=50, ge=1, le=200),
    offset:      int = Query(default=0, ge=0),
    asset_type:  Optional[str] = Query(default=None, max_length=40, pattern='^[A-Za-z_]+$'),
    changed_days: Optional[int] = Query(default=None, ge=1, le=365),
    review:      Optional[bool] = None,
) -> ProgramPage:
    """
    One page of the program directory, filtered and sorted, with the total.
    `flags` keeps programs with every named badge (triage_active,
    fast_payments, safe_harbor, open_scope); `asset_type` those whose latest
    scope has that kind of asset; `changed_days` those whose scope changed
    within that many days; `review` those with a widened scope waiting to
    be adopted into their vault.
    """

    return await bounty.directory(
        search, submissions, bounties, watched, account_id, visibility, listed, vault, reported, tuple(flags), sort, order == 'desc', limit, offset,
        asset_type=asset_type, changed_days=changed_days, review=review,
    )


@router.get('/programs', response_model=List[ProgramRead])
async def list_programs(
    bounty:      BountyReportService = Bounty,
    search:      Optional[str] = Query(default=None, max_length=120),
    submissions: Optional[str] = Query(default=None, pattern='^(open|paused|closed|unknown)$'),
    bounties:    Optional[bool] = None,
    watched:     Optional[bool] = None,
    account_id:  Optional[int] = None,
) -> List[ProgramRead]:
    """
    The program directory with filters.
    """

    return await bounty.programs(search, submissions, bounties, watched, account_id)


@router.get('/programs/{program_id}', response_model=ProgramDetail)
async def get_program(program_id: int, bounty: BountyReportService = Bounty) -> ProgramDetail:
    """
    One program with its policy and the provider's raw fields.
    """

    return await bounty.program_detail(program_id)


@router.get('/programs/{program_id}/picture')
async def get_program_picture(program_id: int, session: SessionDep, container: ContainerDep) -> Response:
    """
    The program's picture, downloaded from its platform once and served
    by Phantom from then on; `404` when it has none or the download
    failed.
    """

    data, mime = await ProgramPictureService(session, container.bus).read(program_id, getattr(container, 'avatar_transport', None))

    return Response(data, media_type=mime, headers={
        'Cache-Control': 'private, max-age=86400',
        'X-Content-Type-Options': 'nosniff',
        'Content-Security-Policy': "default-src 'none'",
    })


@router.patch('/programs/{program_id}', response_model=ProgramRead)
async def update_program(program_id: int, payload: ProgramUpdate, bounty: BountyReportService = Bounty) -> ProgramRead:
    """
    Watch or unwatch a program.
    """

    return await bounty.update_program(program_id, payload)


@router.get('/programs/{program_id}/snapshots', response_model=List[SnapshotRead])
async def list_snapshots(program_id: int, bounty: BountyReportService = Bounty) -> List[SnapshotRead]:
    """
    Scope snapshots, newest first, each with its difference.
    """

    return await bounty.snapshots(program_id)


@router.post('/programs/{program_id}/refresh', response_model=SnapshotRead)
async def refresh_program(program_id: int, bounty: BountyReportService = Bounty) -> SnapshotRead:
    """
    Fetch the program and its scope; a changed scope makes a snapshot.
    """

    return await bounty.refresh_scope(program_id)


@router.post('/programs/{program_id}/snapshots/{snapshot_id}/adopt', response_model=SnapshotRead)
async def adopt_snapshot(program_id: int, snapshot_id: int, bounty: BountyReportService = Bounty) -> SnapshotRead:
    """
    Apply the reviewed latest snapshot to the linked vault.
    """

    return await bounty.adopt(program_id, snapshot_id)


@router.post('/programs/{program_id}/vault', response_model=ProgramRead, status_code=http.HTTP_201_CREATED)
async def vault_from_program(program_id: int, payload: VaultFromProgram, session: SessionDep, container: ContainerDep, bounty: BountyReportService = Bounty) -> ProgramRead:
    """
    Create a vault from the program's latest scope, with confirmation. The
    program's picture, when the platform gives one, becomes the vault's;
    a picture that cannot be read leaves the vault with its initials.
    """

    created = await bounty.create_vault(program_id, payload)

    if created.vault_id is not None:
        try:
            await VaultAvatarService(session, container.bus).from_program(created.vault_id, getattr(container, 'avatar_transport', None))

        except PhantomError as error:
            logger.info('No picture for vault %d: %s', created.vault_id, error)

    return created


@router.put('/programs/{program_id}/workspace', response_model=ProgramRead)
async def use_program(program_id: int, payload: ProgramWorkspace, bounty: BountyReportService = Bounty) -> ProgramRead:
    """
    Test within the program's latest scope in an existing vault, with
    confirmation; the vault's scope is turned on.
    """

    return await bounty.use(program_id, payload)


@router.delete('/programs/{program_id}/workspace', response_model=ProgramRead)
async def leave_program(program_id: int, bounty: BountyReportService = Bounty) -> ProgramRead:
    """
    Take the program's scope out of the vault that follows it.
    """

    return await bounty.leave(program_id)


@router.post('/accounts/{account_id}/reports/sync', response_model=ReportSyncResult)
async def sync_reports(account_id: int, bounty: BountyReportService = Bounty) -> ReportSyncResult:
    """
    Read the account's own reports (read-only).
    """

    return await bounty.sync_reports(account_id)


@router.get('/reports', response_model=List[ExternalReportRead])
async def list_reports(
    bounty:     BountyReportService = Bounty,
    state:      Optional[str] = Query(default=None, max_length=48),
    program:    Optional[str] = Query(default=None, max_length=120),
    account_id: Optional[int] = None,
) -> List[ExternalReportRead]:
    """
    Synced reports, newest first, each with its linked findings.
    """

    return await bounty.reports(state, program, account_id)


@router.put('/findings/{vault_id}/{finding_id}/report', response_model=Optional[ExternalReportRead])
async def link_report(vault_id: int, finding_id: int, payload: FindingReportLink, bounty: BountyReportService = Bounty) -> Optional[ExternalReportRead]:
    """
    Link a finding to a synced report, or unlink it (`report_id: null`).
    """

    return await bounty.link(vault_id, finding_id, payload.report_id)


@router.get('/programs/{program_id}/policy-history', response_model=List[PolicyVersion])
async def policy_history(program_id: int, research: BountyResearch) -> List[PolicyVersion]:
    """
    The program's policy text at each fetch where it changed, newest first.
    """

    return await research.policy_history(program_id)


@router.get('/views', response_model=List[ProgramViewRead])
async def program_views(research: BountyResearch) -> List[ProgramViewRead]:
    """
    Saved views of the directory, pinned first.
    """

    return await research.views()


@router.post('/views', response_model=ProgramViewRead, status_code=201)
async def create_program_view(payload: ProgramViewCreate, research: BountyResearch) -> ProgramViewRead:
    """
    Save the directory's filters, sort and search under a name.
    """

    return await research.create_view(payload)


@router.patch('/views/{view_id}', response_model=ProgramViewRead)
async def update_program_view(view_id: int, payload: ProgramViewUpdate, research: BountyResearch) -> ProgramViewRead:
    """
    Rename, pin or replace the filters of a saved view.
    """

    return await research.update_view(view_id, payload)


@router.delete('/views/{view_id}', status_code=204)
async def delete_program_view(view_id: int, research: BountyResearch) -> Response:
    """
    Delete a saved view.
    """

    await research.delete_view(view_id)

    return Response(status_code=204)


@router.get('/accounts/{account_id}/runs', response_model=List[SyncRunRead])
async def sync_runs(account_id: int, session: SessionDep, container: ContainerDep, limit: int = Query(default=50, ge=1, le=200)) -> List[SyncRunRead]:
    """
    The account's reads from the platform, newest first: program syncs,
    scope refreshes and report syncs with their outcome, counts, error
    code and unknown values the platform sent.
    """

    return await BountyRunService(session, container.bus).runs(account_id, limit)


def manual_service(session: SessionDep, container: ContainerDep) -> ManualEngagementService:
    """
    Provide a ManualEngagementService.
    """

    return ManualEngagementService(session, container.bus, container.settings, transport=getattr(container, 'bounty_transport', None))


Engagements = Annotated[ManualEngagementService, Depends(manual_service)]


@router.post('/engagements', response_model=ProgramDetail, status_code=201)
async def create_engagement(payload: ManualEngagement, engagements: Engagements) -> ProgramDetail:
    """
    Record a private engagement: its rules, source link, scope file
    (lines, CSV or JSON) and the authorization record.
    """

    return await engagements.create(payload)


@router.patch('/engagements/{engagement_id}', response_model=ProgramDetail)
async def update_engagement(engagement_id: int, payload: ManualEngagementUpdate, engagements: Engagements) -> ProgramDetail:
    """
    Edit a private engagement; a new scope is kept as a new snapshot.
    """

    return await engagements.update(engagement_id, payload)


@router.get('/programs/{program_id}/dashboard', response_model=DashboardRead)
async def program_dashboard(program_id: int, session: SessionDep, container: ContainerDep) -> DashboardRead:
    """
    The program's scope version and latest change and, with a vault, its
    engagement rules and the research done there.
    """

    return await BountyInsightService(session, container.bus).dashboard(program_id)


@router.get('/overview', response_model=List[OverviewRow])
async def research_overview(session: SessionDep, container: ContainerDep) -> List[OverviewRow]:
    """
    Every program with a vault: last activity, findings by status, report
    drafts and your notes, most recent first.
    """

    return await BountyInsightService(session, container.bus).overview()


@router.get('/analytics', response_model=AnalyticsRead)
async def bounty_analytics(session: SessionDep, container: ContainerDep, account_id: Optional[int] = None) -> AnalyticsRead:
    """
    Your reports' outcomes by the platforms' states and the rewards the
    platforms recorded as earned; no estimates.
    """

    return await BountyInsightService(session, container.bus).analytics(account_id)


@router.get('/programs/{program_id}/hacktivity')
async def program_hacktivity(program_id: int, bounty: BountyReportService = Bounty) -> List[dict]:
    """
    The program's disclosed reports on the platform (HackerOne), read now
    and not stored; only disclosed ones are returned.
    """

    return await bounty.hacktivity(program_id)


@router.get('/accounts/{account_id}/earnings')
async def account_earnings(account_id: int, bounty: BountyReportService = Bounty) -> dict:
    """
    The account's balance, earnings and payouts as the platform recorded
    them (HackerOne), read now and not stored.
    """

    return await bounty.earnings(account_id)


@router.get('/reports/{report_id}/activity')
async def report_activity(report_id: int, bounty: BountyReportService = Bounty) -> dict:
    """
    A synced report's details and activity, read now from its platform and
    not stored.
    """

    return await bounty.activity(report_id)
