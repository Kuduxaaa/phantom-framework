"""
FastAPI dependencies.

Services are created per request with a request-scoped session and the
application's runtime container, so routers stay thin and never construct
infrastructure themselves.
"""

from typing import Annotated, AsyncIterator

from fastapi import Depends, Request
from sqlalchemy.ext.asyncio import AsyncSession

from app.runtime.container import Container
from app.services.collection_service import CollectionService
from app.services.session_profile_service import SessionProfileService
from app.services.session_login import SessionLoginService
from app.services.engagement_service import EngagementService
from app.services.scope_service import ScopeService
from app.services.sequencer_service import SequencerService
from app.services.agents import AgentServices
from app.services.annotations import AnnotationServices
from app.services.assets import AssetServices
from app.services.capture import RetentionService
from app.services.access import AccessService
from app.services.browser_drive import BrowserDriveService
from app.services.observation_service import ObservationService
from app.services.team_service import TeamService
from app.services.recon_service import ReconService
from app.services.comparer import ComparerService
from app.services.flow_delete_service import FlowDeleteService
from app.services.files import FileServices
from app.services.finding_service import FindingService
from app.services.har import HarExportService, HarImportService
from app.services.intercept_service import InterceptService
from app.services.rewrite_service import RewriteService
from app.services.intruder import IntruderServices
from app.services.notes import NoteServices
from app.services.reports import ReportServices
from app.services.payloads import PayloadServices
from app.services.providers import ProviderServices
from app.services.proxy_service import ProxyService
from app.services.repeater import RepeaterServices
from app.services.scan_service import ScanService
from app.services.autopilot_service import AutopilotService
from app.services.plan_service import PlanService
from app.services.body_export_service import BodyExportService
from app.services.setting_service import SettingService
from app.services.setup_service import SetupService
from app.services.signature_service import SignatureService
from app.services.skills import SkillServices
from app.services.target_service import TargetService
from app.services.workspace_service import WorkspaceService
from app.services.websocket import WsFrameService


def get_container(request: Request) -> Container:
    """
    Runtime container of the running application.

    Args:
        request: Incoming request.

    Returns:
        The container stored on application state.
    """

    return request.app.state.container


ContainerDep = Annotated[Container, Depends(get_container)]


async def get_session(container: ContainerDep) -> AsyncIterator[AsyncSession]:
    """
    Request-scoped database session.

    Args:
        container: Runtime container.

    Yields:
        AsyncSession closed after the response is sent.
    """

    async with container.session_factory() as session:
        yield session


SessionDep = Annotated[AsyncSession, Depends(get_session)]


def workspace_service(session: SessionDep, container: ContainerDep) -> WorkspaceService:
    """
    Provide a WorkspaceService.
    """

    return WorkspaceService(session, container.bus)


def target_service(session: SessionDep, container: ContainerDep) -> TargetService:
    """
    Provide a TargetService.
    """

    return TargetService(session, container.bus, container.runner, container.engagement)


def finding_service(session: SessionDep, container: ContainerDep) -> FindingService:
    """
    Provide a FindingService.
    """

    return FindingService(session, container.bus)


def signature_service(session: SessionDep, container: ContainerDep) -> SignatureService:
    """
    Provide a SignatureService.
    """

    return SignatureService(session, container.bus)


def scan_service(session: SessionDep, container: ContainerDep) -> ScanService:
    """
    Provide a ScanService.
    """

    return ScanService(session, container.bus, container.runner, container.registry)


def autopilot_service(session: SessionDep, container: ContainerDep) -> AutopilotService:
    """
    Provide an AutopilotService.
    """

    return AutopilotService(session, container.bus, container.runner, container.registry, container.autopilot)


def plan_service(session: SessionDep, container: ContainerDep) -> PlanService:
    """
    Provide a PlanService.
    """

    return PlanService(session, container.bus)


def proxy_service(session: SessionDep, container: ContainerDep) -> ProxyService:
    """
    Provide a ProxyService.
    """

    return ProxyService(session, container.bus, container.safety, container.engagement)


def intercept_service(session: SessionDep, container: ContainerDep) -> InterceptService:
    """
    Provide an InterceptService.
    """

    return InterceptService(session, container.bus, container.proxy.intercept)


def rewrite_service(session: SessionDep, container: ContainerDep) -> RewriteService:
    """
    Provide a RewriteService.
    """

    return RewriteService(session, container.bus, container.proxy.intercept)


def setting_service(session: SessionDep, container: ContainerDep) -> SettingService:
    """
    Provide a SettingService.
    """

    return SettingService(session, container.bus)


def setup_service(session: SessionDep, container: ContainerDep) -> SetupService:
    """
    Provide a SetupService.
    """

    return SetupService(session, container.bus)


def payload_services(session: SessionDep, container: ContainerDep) -> PayloadServices:
    """
    Provide the payload collection services.
    """

    return PayloadServices(session, container.bus)


def annotation_services(session: SessionDep, container: ContainerDep) -> AnnotationServices:
    """
    Provide the tag, annotation and saved view services.
    """

    return AnnotationServices(session, container.bus)


def body_export_service(session: SessionDep, container: ContainerDep) -> BodyExportService:
    """
    Provide a BodyExportService.
    """

    return BodyExportService(session, container.bus)


def har_export_service(session: SessionDep, container: ContainerDep) -> HarExportService:
    """
    Provide a HarExportService.
    """

    return HarExportService(session, container.bus)


def har_import_service(session: SessionDep, container: ContainerDep) -> HarImportService:
    """
    Provide a HarImportService.
    """

    return HarImportService(session, container.bus)


def retention_service(session: SessionDep, container: ContainerDep) -> RetentionService:
    """
    Provide a RetentionService with the live skip counters.
    """

    return RetentionService(session, container.bus, container.proxy.capture.skipped)


def flow_delete_service(session: SessionDep, container: ContainerDep) -> FlowDeleteService:
    """
    Provide a FlowDeleteService.
    """

    return FlowDeleteService(session, container.bus)


def ws_frame_service(session: SessionDep, container: ContainerDep) -> WsFrameService:
    """
    Provide a WsFrameService.
    """

    return WsFrameService(session, container.bus)


def intruder_services(session: SessionDep, container: ContainerDep) -> IntruderServices:
    """
    Provide the Intruder services bound to the executor.
    """

    return IntruderServices(session, container.bus, container.intruder)


def repeater_services(session: SessionDep, container: ContainerDep) -> RepeaterServices:
    """
    Provide the Repeater services bound to the sends in flight.
    """

    return RepeaterServices(session, container.bus, container.repeater)


def note_services(session: SessionDep, container: ContainerDep) -> NoteServices:
    """
    Provide the research notebook services.
    """

    return NoteServices(session, container.bus)


def file_services(session: SessionDep, container: ContainerDep) -> FileServices:
    """
    Provide the workspace file services.
    """

    return FileServices(session, container.bus, container.files)


def skill_services(session: SessionDep, container: ContainerDep) -> SkillServices:
    """
    Provide the skill registry services.
    """

    return SkillServices(session, container.bus)


def report_services(session: SessionDep, container: ContainerDep) -> ReportServices:
    """
    Provide the Report Studio services.
    """

    return ReportServices(session, container.bus)


def access_service(session: SessionDep, container: ContainerDep) -> AccessService:
    """
    Provide the access-check service bound to its executor.
    """

    return AccessService(session, container.bus, container.access)


def recon_service(session: SessionDep, container: ContainerDep) -> ReconService:
    """
    Provide the recon service bound to its executor.
    """

    return ReconService(session, container.bus, container.recon)


def browser_drive_service(session: SessionDep, container: ContainerDep) -> BrowserDriveService:
    """
    Provide the service that drives the research browser.
    """

    return BrowserDriveService(session, container)


def observation_service(session: SessionDep, container: ContainerDep) -> ObservationService:
    """
    Provide the service that reads recorded traffic.
    """

    return ObservationService(session, container.bus)


def team_service(session: SessionDep, container: ContainerDep) -> TeamService:
    """
    Provide the service of the user's agents.
    """

    return TeamService(session, container.bus)


def comparer_service(session: SessionDep, container: ContainerDep) -> ComparerService:
    """
    Provide the comparison service.
    """

    return ComparerService(session, container.bus)


def asset_services(session: SessionDep, container: ContainerDep) -> AssetServices:
    """
    Provide the asset services.
    """

    return AssetServices(session, container.bus)


def agent_services(session: SessionDep, container: ContainerDep) -> AgentServices:
    """
    Provide the connection services (tokens, agents, audit).
    """

    return AgentServices(session, container.bus, container.agents)


def provider_services(session: SessionDep, container: ContainerDep) -> ProviderServices:
    """
    Provide the model provider services.
    """

    return ProviderServices(session, container.bus, container.agents, container.providers.state)


def collection_service(session: SessionDep, container: ContainerDep) -> CollectionService:
    """
    Provide a CollectionService.
    """

    return CollectionService(session, container.bus)


def session_login_service(session: SessionDep, container: ContainerDep) -> SessionLoginService:
    """
    Provide a SessionLoginService.
    """

    return SessionLoginService(session, container.bus, container.settings)


def session_profile_service(session: SessionDep, container: ContainerDep) -> SessionProfileService:
    """
    Provide a SessionProfileService.
    """

    return SessionProfileService(session, container.bus, container.settings)


def sequencer_service(session: SessionDep, container: ContainerDep) -> SequencerService:
    """
    Provide a SequencerService.
    """

    return SequencerService(session, container.bus)


def scope_service(session: SessionDep, container: ContainerDep) -> ScopeService:
    """
    Provide a ScopeService.
    """

    return ScopeService(session, container.bus)


def engagement_service(session: SessionDep, container: ContainerDep) -> EngagementService:
    """
    Provide an EngagementService.
    """

    return EngagementService(session, container.bus, container.engagement)


WorkspaceDep = Annotated[WorkspaceService, Depends(workspace_service)]
Targets = Annotated[TargetService, Depends(target_service)]
Findings = Annotated[FindingService, Depends(finding_service)]
Signatures = Annotated[SignatureService, Depends(signature_service)]
Scans = Annotated[ScanService, Depends(scan_service)]
Autopilot = Annotated[AutopilotService, Depends(autopilot_service)]
Plans = Annotated[PlanService, Depends(plan_service)]
Proxy = Annotated[ProxyService, Depends(proxy_service)]
Intercept = Annotated[InterceptService, Depends(intercept_service)]
Rewrites = Annotated[RewriteService, Depends(rewrite_service)]
AppSettings = Annotated[SettingService, Depends(setting_service)]
Setup = Annotated[SetupService, Depends(setup_service)]
Payloads = Annotated[PayloadServices, Depends(payload_services)]
BodyExports = Annotated[BodyExportService, Depends(body_export_service)]
Annotations = Annotated[AnnotationServices, Depends(annotation_services)]
HarExports = Annotated[HarExportService, Depends(har_export_service)]
HarImports = Annotated[HarImportService, Depends(har_import_service)]
Retention = Annotated[RetentionService, Depends(retention_service)]
FlowDeletes = Annotated[FlowDeleteService, Depends(flow_delete_service)]
Engagement = Annotated[EngagementService, Depends(engagement_service)]
Scope = Annotated[ScopeService, Depends(scope_service)]
Sequencer = Annotated[SequencerService, Depends(sequencer_service)]
Collections = Annotated[CollectionService, Depends(collection_service)]
SessionProfiles = Annotated[SessionProfileService, Depends(session_profile_service)]
SessionLogins = Annotated[SessionLoginService, Depends(session_login_service)]
WsFrames = Annotated[WsFrameService, Depends(ws_frame_service)]
Intruder = Annotated[IntruderServices, Depends(intruder_services)]
Repeater = Annotated[RepeaterServices, Depends(repeater_services)]
Notes = Annotated[NoteServices, Depends(note_services)]
Files = Annotated[FileServices, Depends(file_services)]
Reports = Annotated[ReportServices, Depends(report_services)]
Skills = Annotated[SkillServices, Depends(skill_services)]
Comparisons = Annotated[ComparerService, Depends(comparer_service)]
Access = Annotated[AccessService, Depends(access_service)]
BrowserDrive = Annotated[BrowserDriveService, Depends(browser_drive_service)]
Observations = Annotated[ObservationService, Depends(observation_service)]
Team = Annotated[TeamService, Depends(team_service)]
Recon = Annotated[ReconService, Depends(recon_service)]
Assets = Annotated[AssetServices, Depends(asset_services)]
Connections = Annotated[AgentServices, Depends(agent_services)]
Providers = Annotated[ProviderServices, Depends(provider_services)]
