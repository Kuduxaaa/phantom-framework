"""
Data access layer.
"""

from app.repositories.agent import AgentRepository
from app.repositories.agent_audit import AgentAuditRepository, AuditFilter
from app.repositories.agent_token import AgentTokenRepository
from app.repositories.ai_provider import AiProviderRepository, AiUsageRepository, SystemConfigRepository
from app.repositories.annotation import AnnotationFilter, AnnotationRepository
from app.repositories.annotation_mark import AnnotationMark, AnnotationMarkRepository
from app.repositories.annotation_object import AnnotationObjectRepository, findings_of_target
from app.repositories.app_setting import AppSettingRepository
from app.repositories.recon_run import ReconRunRepository
from app.repositories.autopilot_run import AutopilotRunRepository
from app.repositories.operation_plan import OperationPlanRepository
from app.repositories.access_check import AccessCheckRepository, AccessExpectationRepository, AccessRowRepository
from app.repositories.asset import AssetRepository
from app.repositories.asset_event import AssetEventRepository
from app.repositories.asset_observation import AssetObservationRepository
from app.repositories.asset_query import AssetFilter
from app.repositories.asset_relation import AssetRelationRepository
from app.repositories.asset_scope import rescope_assets
from app.repositories.asset_sources import AssetSourceRepository
from app.repositories.attack import AttackRepository
from app.repositories.attack_result import AttackResultRepository, ResultFilter
from app.repositories.bridge_conversation import ConversationFilter, ConversationRepository
from app.repositories.bridge_event import EventRepository, WorkspaceContextRepository
from app.repositories.bridge_message import MessageRepository
from app.repositories.bridge_task import ApprovalRepository, TaskFilter, TaskRepository
from app.repositories.comparison import ComparisonRepository
from app.repositories.file_query import FileFilter
from app.repositories.file_revision import FileRevisionRepository
from app.repositories.finding import FindingFilter, FindingRepository
from app.repositories.flow_delete import FlowDeleteRepository
from app.repositories.flow_match import FlowMatch
from app.repositories.flow_retention import FlowRetentionRepository, PruneMatch
from app.repositories.note import NoteRepository
from app.repositories.note_folder import NoteFolderRepository
from app.repositories.note_link import NoteLinkRepository
from app.repositories.note_object import NoteObjectRepository
from app.repositories.note_query import NoteCursor, NoteFilter
from app.repositories.note_revision import NoteRevisionRepository
from app.repositories.payload_collection import CollectionFilter, PayloadCollectionRepository
from app.repositories.payload_item import PayloadItemRepository
from app.repositories.proxy_flow import FlowFilter, ProxyFlowRepository
from app.repositories.repeater_send import RepeaterSendRepository
from app.repositories.repeater_tab import RepeaterTabRepository
from app.repositories.report import ReportRepository, ReportSectionRepository
from app.repositories.report_review import ReportCommentRepository, ReportSnapshotRepository
from app.repositories.report_source import ReportSourceRepository
from app.repositories.saved_view import SavedViewRepository
from app.repositories.scan import ScanRepository
from app.repositories.scope_entry import ScopeEntryRepository
from app.repositories.skill import SkillRepository, SkillUsageRepository, SkillVersionRepository
from app.repositories.signature import SignatureRepository
from app.repositories.tag import TagRepository
from app.repositories.target import TargetRepository
from app.repositories.workspace import WorkspaceRepository
from app.repositories.research_file import ResearchFileRepository
from app.repositories.file_attachment import FileAttachmentRepository
from app.repositories.ws_frame import FrameFilter, WsFrameRepository
from app.repositories.ws_session import WsSessionRepository


__all__ = [
    'AccessCheckRepository',
    'ReconRunRepository',
    'AutopilotRunRepository',
    'OperationPlanRepository',
    'AccessExpectationRepository',
    'AccessRowRepository',
    'AgentAuditRepository',
    'AgentRepository',
    'AgentTokenRepository',
    'AiProviderRepository',
    'AiUsageRepository',
    'ApprovalRepository',
    'ConversationFilter',
    'ConversationRepository',
    'EventRepository',
    'MessageRepository',
    'TaskFilter',
    'TaskRepository',
    'WorkspaceContextRepository',
    'AuditFilter',
    'AnnotationFilter',
    'AnnotationMark',
    'AnnotationMarkRepository',
    'AnnotationObjectRepository',
    'AnnotationRepository',
    'AppSettingRepository',
    'AssetEventRepository',
    'AssetFilter',
    'AssetObservationRepository',
    'AssetRelationRepository',
    'AssetRepository',
    'AssetSourceRepository',
    'AttackRepository',
    'AttackResultRepository',
    'CollectionFilter',
    'ComparisonRepository',
    'FileFilter',
    'FileRevisionRepository',
    'FindingFilter',
    'FindingRepository',
    'FlowDeleteRepository',
    'FlowFilter',
    'FrameFilter',
    'FlowMatch',
    'FlowRetentionRepository',
    'NoteCursor',
    'NoteFilter',
    'NoteFolderRepository',
    'NoteLinkRepository',
    'NoteObjectRepository',
    'NoteRepository',
    'NoteRevisionRepository',
    'PayloadCollectionRepository',
    'PayloadItemRepository',
    'ProxyFlowRepository',
    'PruneMatch',
    'RepeaterSendRepository',
    'RepeaterTabRepository',
    'ReportCommentRepository',
    'ReportRepository',
    'ReportSectionRepository',
    'ReportSnapshotRepository',
    'ReportSourceRepository',
    'ResultFilter',
    'SavedViewRepository',
    'ScanRepository',
    'SignatureRepository',
    'SkillRepository',
    'SkillUsageRepository',
    'SkillVersionRepository',
    'TagRepository',
    'TargetRepository',
    'ResearchFileRepository',
    'FileAttachmentRepository',
    'WorkspaceRepository',
    'WsFrameRepository',
    'WsSessionRepository',
    'findings_of_target',
    'rescope_assets',
    'SystemConfigRepository',
    'ScopeEntryRepository',
]
