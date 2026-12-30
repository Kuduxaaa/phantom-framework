"""
The services of one MCP tool call.

Built exactly like the REST API dependencies, so a tool and an endpoint
run the same use case with the same collaborators.
"""

from sqlalchemy.ext.asyncio import AsyncSession

from app.runtime.container import Container
from app.services.collection_service import CollectionService
from app.services.session_profile_service import SessionProfileService
from app.services.engagement_service import EngagementService
from app.services.scope_service import ScopeService
from app.services.sequencer_service import SequencerService
from app.services.annotations import AnnotationServices
from app.services.bridge import BridgeServices
from app.services.assets import AssetServices
from app.services.autopilot_service import AutopilotService
from app.services.plan_service import PlanService
from app.services.capture import RetentionService
from app.services.access import AccessService
from app.services.browser_drive import BrowserDriveService
from app.services.observation_service import ObservationService
from app.services.recon_service import ReconService
from app.services.comparer import ComparerService
from app.services.files import FileServices
from app.services.finding_service import FindingService
from app.services.flow_delete_service import FlowDeleteService
from app.services.har import HarExportService, HarImportService
from app.services.intercept_service import InterceptService
from app.services.rewrite_service import RewriteService
from app.services.intruder import IntruderServices
from app.services.notes import NoteServices
from app.services.payloads import PayloadServices
from app.services.proxy_service import ProxyService
from app.services.repeater import RepeaterServices
from app.services.reports import ReportServices
from app.services.sandbox_service import SandboxService
from app.services.web_service import WebService
from app.services.scan_service import ScanService
from app.services.setting_service import SettingService
from app.services.signature_service import SignatureService
from app.services.skills import SkillServices
from app.services.target_service import TargetService
from app.services.workspace_service import WorkspaceService
from app.services.websocket import WsFrameService
from app.services.workflows.definitions import WorkflowService


class Services:
    """
    The services of one unit of work, built like the API dependencies.

    Attributes:
        session: Database session of this tool call.
        container: Runtime container.
    """

    def __init__(self, session: AsyncSession, container: Container):
        self.session = session
        self.container = container

    @property
    def workspace(self) -> WorkspaceService:
        """
        Workspace use cases.
        """

        return WorkspaceService(self.session, self.container.bus)

    @property
    def targets(self) -> TargetService:
        """
        Target use cases.
        """

        return TargetService(self.session, self.container.bus, self.container.runner, self.container.engagement)

    @property
    def bridge(self) -> BridgeServices:
        """
        Agent Bridge use cases.
        """

        return self.container.bridge.services(self.session)

    @property
    def findings(self) -> FindingService:
        """
        Finding use cases.
        """

        return FindingService(self.session, self.container.bus)

    @property
    def signatures(self) -> SignatureService:
        """
        Signature use cases.
        """

        return SignatureService(self.session, self.container.bus)

    @property
    def session_profiles(self) -> SessionProfileService:
        """
        Session profiles (values never leave the service).
        """

        return SessionProfileService(self.session, self.container.bus, self.container.settings)

    @property
    def collections(self) -> CollectionService:
        """
        Request collections.
        """

        return CollectionService(self.session, self.container.bus)

    @property
    def sequencer(self) -> SequencerService:
        """
        Randomness analysis.
        """

        return SequencerService(self.session, self.container.bus)

    @property
    def scope(self) -> ScopeService:
        """
        Typed scope entries.
        """

        return ScopeService(self.session, self.container.bus)

    @property
    def engagement(self) -> EngagementService:
        """
        Engagement rules and decisions.
        """

        return EngagementService(self.session, self.container.bus, self.container.engagement)

    @property
    def scans(self) -> ScanService:
        """
        Scan use cases.
        """

        return ScanService(self.session, self.container.bus, self.container.runner, self.container.registry)

    @property
    def autopilot(self) -> AutopilotService:
        """
        Autopilot run use cases.
        """

        return AutopilotService(
            self.session, self.container.bus, self.container.runner, self.container.registry, self.container.autopilot,
        )

    @property
    def plan(self) -> PlanService:
        """
        Operation-plan use cases.
        """

        return PlanService(self.session, self.container.bus)

    @property
    def sandbox(self) -> SandboxService:
        """
        External command-line tools.
        """

        return SandboxService(self.session, self.container.bus, self.container.sandbox, self.container.engagement, self.container.providers.state.own_service_ports())

    @property
    def web(self) -> WebService:
        """
        Public pages and web search.
        """

        return WebService(self.session, self.container.bus, self.container.settings, self.container.safety, self.container.providers.state.own_service_ports())

    @property
    def proxy(self) -> ProxyService:
        """
        HTTP history and replay use cases.
        """

        return ProxyService(self.session, self.container.bus, self.container.safety, self.container.engagement)

    @property
    def flow_deletes(self) -> FlowDeleteService:
        """
        Deleting chosen flows from history.
        """

        return FlowDeleteService(self.session, self.container.bus)

    @property
    def intercept(self) -> InterceptService:
        """
        Intercept use cases.
        """

        return InterceptService(self.session, self.container.bus, self.container.proxy.intercept)

    @property
    def rewrites(self) -> RewriteService:
        """
        Match and replace rules of the proxy.
        """

        return RewriteService(self.session, self.container.bus, self.container.proxy.intercept)

    @property
    def settings(self) -> SettingService:
        """
        Persisted settings (read-only for agents where policies are concerned).
        """

        return SettingService(self.session, self.container.bus)

    @property
    def payloads(self) -> PayloadServices:
        """
        Payload collections, items, import and export.
        """

        return PayloadServices(self.session, self.container.bus)

    @property
    def annotations(self) -> AnnotationServices:
        """
        Tags, annotations and saved views.
        """

        return AnnotationServices(self.session, self.container.bus)

    @property
    def har_exports(self) -> HarExportService:
        """
        HAR export of HTTP history.
        """

        return HarExportService(self.session, self.container.bus)

    @property
    def har_imports(self) -> HarImportService:
        """
        HAR import into HTTP history.
        """

        return HarImportService(self.session, self.container.bus)

    @property
    def retention(self) -> RetentionService:
        """
        History retention, prune previews and storage statistics.
        """

        return RetentionService(self.session, self.container.bus, self.container.proxy.capture.skipped)

    @property
    def ws_frames(self) -> WsFrameService:
        """
        Frames of WebSocket sessions.
        """

        return WsFrameService(self.session, self.container.bus)

    @property
    def intruder(self) -> IntruderServices:
        """
        Intruder attacks, their lifecycle and results.
        """

        return IntruderServices(self.session, self.container.bus, self.container.intruder)

    @property
    def repeater(self) -> RepeaterServices:
        """
        Repeater tabs, sends and send history.
        """

        return RepeaterServices(self.session, self.container.bus, self.container.repeater)

    @property
    def notes(self) -> NoteServices:
        """
        Research notes, folders, references and exports.
        """

        return NoteServices(self.session, self.container.bus)

    @property
    def files(self) -> FileServices:
        """
        Workspace files, contents, revisions and storage.
        """

        return FileServices(self.session, self.container.bus, self.container.files)

    @property
    def reports(self) -> ReportServices:
        """
        Reports, sections, review and renderings.
        """

        return ReportServices(self.session, self.container.bus)

    @property
    def access(self) -> AccessService:
        """
        Access checks (broken access control).
        """

        return AccessService(self.session, self.container.bus, self.container.access)

    @property
    def browser(self) -> BrowserDriveService:
        """
        Drive the research browser.
        """

        return BrowserDriveService(self.session, self.container)

    @property
    def observations(self) -> ObservationService:
        """
        What recorded traffic shows.
        """

        return ObservationService(self.session, self.container.bus)

    @property
    def recon(self) -> ReconService:
        """
        Recon runs.
        """

        return ReconService(self.session, self.container.bus, self.container.recon)

    @property
    def comparer(self) -> ComparerService:
        """
        Saved comparisons of two flows.
        """

        return ComparerService(self.session, self.container.bus)

    @property
    def assets(self) -> AssetServices:
        """
        Asset inventory, sync, imports and graph.
        """

        return AssetServices(self.session, self.container.bus)

    @property
    def workflows(self) -> WorkflowService:
        """
        Workflow definitions; agents draft, the user decides.
        """

        return WorkflowService(self.session, self.container.bus)

    @property
    def skills(self) -> SkillServices:
        """
        The skill registry: library, versions, transfer and disclosure.
        """

        return SkillServices(self.session, self.container.bus)
