"""
The Phantom capabilities a skill may name in `compatible_with`.

A skill refers to what Phantom can do (diff two responses in the Comparer,
send from Repeater, validate a report), never to the function name of a
particular agent or model provider. Each id maps to the grant an agent
needs to use it and the MCP tools behind it, so the engine can tell a
reader which capabilities it may use. Capabilities marked `agents=False`
stay with the user whatever an agent is granted (hard user-only rules).
"""

from dataclasses import dataclass
from typing import Dict, Optional, Tuple

from app.core.agents.permissions import Action, Resource


@dataclass(frozen=True)
class SkillCapability:
    """
    One capability a skill can refer to.

    Attributes:
        id: Stable id, `area.verb`.
        label: What it does, for people.
        grant: The grant an agent needs, or None when nothing is needed.
        tools: MCP tools that serve it.
        agents: Whether an agent can ever be allowed to use it.
    """

    id:     str
    label:  str
    grant:  Optional[Tuple[Resource, Action]]
    tools:  Tuple[str, ...] = ()
    agents: bool = True

    @property
    def grant_label(self) -> Optional[str]:
        """
        The grant as `resource.action`.
        """

        return f'{self.grant[0].value}.{self.grant[1].value}' if self.grant else None


CATALOG: Tuple[SkillCapability, ...] = (
    SkillCapability('workspace.scope', 'Read the workspace and its scope rules', (Resource.ENGAGEMENT, Action.READ), ('workspace_get',)),
    SkillCapability('workspace.scope_change', 'Change the workspace scope', (Resource.ENGAGEMENT, Action.UPDATE), ('workspace_update',)),
    SkillCapability('targets.read', 'Read targets', (Resource.ENGAGEMENT, Action.READ), ('target_list', 'target_get')),
    SkillCapability('history.read', 'Search and read HTTP history', (Resource.HTTP_EVIDENCE, Action.READ), ('flow_list', 'flow_get', 'flow_body')),
    SkillCapability('history.export', 'Export HTTP history as HAR', (Resource.HTTP_EVIDENCE, Action.EXPORT), ('flow_export_har',)),
    SkillCapability('flow.replay', 'Replay a recorded request', (Resource.TESTING, Action.EXECUTE), ('flow_replay',)),
    SkillCapability('repeater.send', 'Send a request from Repeater', (Resource.TESTING, Action.EXECUTE), ('repeater_send',)),
    SkillCapability('repeater.read', 'Read Repeater tabs and sends', (Resource.WORKSPACE, Action.READ), ('repeater_tab_list', 'repeater_sends_list')),
    SkillCapability('intruder.attack', 'Run an Intruder attack', (Resource.TESTING, Action.EXECUTE), ('attack_create', 'attack_start')),
    SkillCapability('recon.run', 'Learn about a host (recon)', (Resource.TESTING, Action.EXECUTE), ('recon_start', 'recon_get')),
    SkillCapability('browser.drive', 'Drive the research browser', (Resource.TESTING, Action.EXECUTE), ('browser_open', 'browser_act', 'browser_read', 'browser_prove')),
    SkillCapability('callbacks.use', 'Make callback URLs and see what reached them', (Resource.TESTING, Action.CREATE), ('callback_create', 'callback_get')),
    SkillCapability('observations.read', 'See what recorded traffic shows', (Resource.HTTP_EVIDENCE, Action.READ), ('observation_list', 'jwt_check')),
    SkillCapability('access.check', 'Run a broken-access-control check', (Resource.TESTING, Action.EXECUTE), ('access_check_run', 'access_check_get')),
    SkillCapability('comparer.diff', 'Diff two responses in the Comparer', (Resource.WORKSPACE, Action.CREATE), ('comparison_create', 'comparison_get')),
    SkillCapability('comparer.read', 'Read saved comparisons', (Resource.WORKSPACE, Action.READ), ('comparison_list', 'comparison_get')),
    SkillCapability('findings.read', 'Read findings and their evidence', (Resource.FINDINGS, Action.READ), ('finding_list', 'finding_get')),
    SkillCapability('findings.update', 'Change a finding (status, severity, evidence)', (Resource.FINDINGS, Action.UPDATE), ('finding_update',)),
    SkillCapability('findings.create', 'Record a finding', (Resource.FINDINGS, Action.CREATE), ('finding_create',)),
    SkillCapability('notes.read', 'Read research notes', (Resource.NOTES, Action.READ), ('note_list', 'note_get')),
    SkillCapability('notes.write', 'Write research notes', (Resource.NOTES, Action.CREATE), ('note_create', 'note_update')),
    SkillCapability('files.read', 'Read workspace files', (Resource.FILES, Action.READ), ('file_list', 'file_read')),
    SkillCapability('assets.read', 'Read the asset inventory and graph', (Resource.WORKSPACE, Action.READ), ('asset_list', 'asset_get', 'asset_graph')),
    SkillCapability('annotations.set', 'Tag, highlight and annotate objects', (Resource.WORKSPACE, Action.UPDATE), ('annotation_set',)),
    SkillCapability('workflows.draft', 'Draft a workflow, turned off', (Resource.WORKSPACE, Action.CREATE), ('workflow_options', 'workflow_create', 'workflow_update')),
    SkillCapability('report.read', 'Read reports', (Resource.REPORTS, Action.READ), ('report_list', 'report_get')),
    SkillCapability('report.draft', 'Draft report sections', (Resource.REPORTS, Action.UPDATE), ('report_section_update', 'report_section_add')),
    SkillCapability('report.validate', 'Validate a report before export', (Resource.REPORTS, Action.READ), ('report_validate',)),
    SkillCapability('report.export', 'Export a report', (Resource.REPORTS, Action.EXPORT), ('report_export',)),
    SkillCapability('report.submit', 'Submit a report to an external program', None, (), agents=False),
    SkillCapability('redaction.policy', 'Change redaction policies', None, (), agents=False),
    SkillCapability('skills.read', 'Read other skills', (Resource.SKILLS, Action.READ), ('skill_list', 'skill_get', 'skill_suggest')),
)

BY_ID: Dict[str, SkillCapability] = {item.id: item for item in CATALOG}


def capability(capability_id: str) -> Optional[SkillCapability]:
    """
    A capability by id, None when Phantom has no such capability.
    """

    return BY_ID.get(capability_id)
