"""
The nodes a workflow may use (`docs/guides/workflows.md`).

Only the nodes declared here exist: a workflow cannot run code, call an
arbitrary address or reach a capability that is not listed. Each node
declares its typed inputs and outputs, its parameters, whether it
changes anything (a dry run skips those), and its risk: `safe` nodes run
on their own, `approval` nodes stop the run until the user approves that
step. Nodes marked `attended` are refused in workflows started by a
schedule or an event.
"""

from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple, Type

from pydantic import BaseModel, ConfigDict, Field

from app.core.reports.kinds import ReportTemplate
from app.models.finding import FindingStatus, Severity


TYPES = ('findings', 'count', 'text', 'report', 'scan')
"""
What travels between nodes: finding ids, a number, a short text, a
report id, a scan id.
"""


class Params(BaseModel):
    model_config = ConfigDict(extra='forbid')


class SelectParams(Params):
    severities: List[Severity] = Field(default_factory=list)
    statuses:   List[FindingStatus] = Field(default_factory=list)
    search:     Optional[str] = Field(default=None, max_length=200)
    limit:      int = Field(default=100, ge=1, le=500)


class MinimumParams(Params):
    minimum: Severity = Severity.MEDIUM


class StatusParams(Params):
    status: FindingStatus


class ReportParams(Params):
    title:    str = Field(min_length=1, max_length=200)
    template: ReportTemplate = ReportTemplate.CUSTOM


class NotifyParams(Params):
    title: str = Field(min_length=1, max_length=200)


class Empty(Params):
    pass


class ScanParams(Params):
    target: str = Field(min_length=1, max_length=255)
    url:    Optional[str] = Field(default=None, max_length=2048)


@dataclass(frozen=True)
class Port:
    name:     str
    type:     str
    optional: bool = False


@dataclass(frozen=True)
class NodeSpec:
    """
    One kind of step.

    Attributes:
        kind: Stable name used in definitions.
        category: ingest, classify, analyze, report, notify or active.
        writes: Whether it changes data; a dry run does not run it.
        risk: `safe`, or `approval` to stop for the user first.
        attended: Refused when the run is not started by the user.
    """

    kind:        str
    title:       str
    category:    str
    description: str
    params:      Type[Params]
    inputs:      Tuple[Port, ...] = ()
    outputs:     Tuple[Port, ...] = ()
    writes:      bool = False
    risk:        str = 'safe'
    attended:    bool = False

    def describe(self) -> Dict[str, object]:
        return {
            'kind': self.kind, 'title': self.title, 'category': self.category, 'description': self.description,
            'inputs': [{'name': port.name, 'type': port.type, 'optional': port.optional} for port in self.inputs],
            'outputs': [{'name': port.name, 'type': port.type} for port in self.outputs],
            'params': self.params.model_json_schema(), 'writes': self.writes, 'risk': self.risk, 'attended': self.attended,
        }


NODES: Dict[str, NodeSpec] = {spec.kind: spec for spec in (
    NodeSpec('findings.select', 'Select findings', 'ingest', 'Findings by severity, status and text, most severe first.', SelectParams, outputs=(Port('findings', 'findings'),)),
    NodeSpec('findings.minimum', 'Keep severe ones', 'classify', 'Keep findings at or above a severity.', MinimumParams, inputs=(Port('findings', 'findings'),), outputs=(Port('findings', 'findings'),)),
    NodeSpec('findings.set_status', 'Set status', 'classify', 'Set the status of the findings, recorded in their history.', StatusParams, inputs=(Port('findings', 'findings'),), outputs=(Port('findings', 'findings'),), writes=True),
    NodeSpec('findings.summarize', 'Summarize', 'analyze', 'Count the findings by severity.', Empty, inputs=(Port('findings', 'findings'),), outputs=(Port('count', 'count'), Port('text', 'text'))),
    NodeSpec('report.create', 'Prepare a report', 'report', 'A report from a template with the findings; it stays a draft for you to review.', ReportParams, inputs=(Port('findings', 'findings'),), outputs=(Port('report', 'report'),), writes=True),
    NodeSpec('notify', 'Notify me', 'notify', 'An in-app notification, with the text it receives.', NotifyParams, inputs=(Port('text', 'text', optional=True),), writes=True),
    NodeSpec('program.refresh', 'Refresh program scope', 'ingest', "Read the linked program's scope from its platform; a narrowing change applies, a widening one waits for you.", Empty, outputs=(Port('text', 'text'),), writes=True),
    NodeSpec('scan.start', 'Start a scan', 'active', 'Queue a scan of a target; scope and the engagement rules are checked when it starts.', ScanParams, outputs=(Port('scan', 'scan'),), writes=True, risk='approval', attended=True),
)}
