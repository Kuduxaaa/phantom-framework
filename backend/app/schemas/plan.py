"""
Operation-plan schemas (`docs/roadmap/m11-autonomous-operations.md`).

What a caller submits to commit a plan, and what the API returns: the
objectives, the recorded facts, and the ready frontier the orchestrator
may dispatch now.
"""

from typing import Annotated, Dict, List, Literal, Optional

from pydantic import Field, StringConstraints, field_validator, model_validator

from app.core.plan import Outcome, Status
from app.schemas.common import ReadSchema, Schema, UTCDateTime


Key = Annotated[str, StringConstraints(min_length=1, max_length=80, strip_whitespace=True)]
Title = Annotated[str, StringConstraints(min_length=1, max_length=2000, strip_whitespace=True)]
Phase = Annotated[str, StringConstraints(max_length=40, strip_whitespace=True)]
Severity = Literal['info', 'low', 'medium', 'high', 'critical']


class PrereqsSpec(Schema):
    """
    What must hold before an objective is ready. Every form is a real
    gate, not advice: the orchestrator waits for all of them.
    """

    blocked_by: List[Key] = Field(default_factory=list, description='Objective keys that must all be completed first.')
    any_of: List[List[Key]] = Field(default_factory=list, description='Groups of objective keys; at least one of each group must be completed.')
    required_fact_ids: List[Key] = Field(default_factory=list, description='Fact ids that must hold — a completed producer and recorded evidence — before it is ready.')


class ObjectiveSpec(Schema):
    """
    One bounded objective in a committed graph.
    """

    key: Key = Field(description='Stable id of the objective within the plan.')
    title: Title = Field(description='What the objective is, in a line.')
    prereqs: PrereqsSpec = Field(default_factory=PrereqsSpec)
    produces_fact_ids: List[Key] = Field(default_factory=list, description='Fact ids this objective may record once it completes.')
    parent_key: Optional[Key] = Field(default=None, description='The umbrella objective this one belongs to, if any.')
    phase: Optional[Phase] = Field(default=None, description='Which phase of the operation it belongs to; explanatory only.')
    priority: int = Field(default=0, description='Ordering hint among ready objectives; explanatory only.')


class PlanCommit(Schema):
    """
    Commit the complete graph of a plan. On a replan, pass the revision the
    graph is built on so a stale view is refused rather than overwriting
    objectives that have since moved on.
    """

    objectives: List[ObjectiveSpec] = Field(min_length=1, description='The complete set of objectives. A replan may change pending or blocked objectives and add new ones, but must carry active, completed and cancelled objectives through unchanged.')
    goal: Optional[Annotated[str, StringConstraints(max_length=4000, strip_whitespace=True)]] = Field(default=None, description='What the operation is for, in your words.')
    conversation_id: Optional[int] = Field(default=None, ge=1, description='The agent conversation the plan is driven from, on first commit.')
    target_id: Optional[int] = Field(default=None, ge=1, description='The target the plan assesses, on first commit.')
    expected_revision: Optional[int] = Field(default=None, ge=1, description='On a replan, the revision the submitted graph is built on.')

    @field_validator('objectives')
    @classmethod
    def _keys_are_unique(cls, objectives: List[ObjectiveSpec]) -> List[ObjectiveSpec]:
        keys = [objective.key for objective in objectives]

        if len(keys) != len(set(keys)):
            raise ValueError('objective keys must be unique')

        return objectives


class ObjectiveUpdate(Schema):
    """
    Move one objective along: dispatch it, complete it with a typed
    outcome and evidence, block it with a reason, or cancel it.
    """

    status: Status = Field(description='The status to move the objective to.')
    outcome: Optional[Outcome] = Field(default=None, description='Required to complete an objective.')
    severity: Optional[Severity] = Field(default=None, description='Severity of the finding, when completing with one: info, low, medium, high or critical.')
    evidence_path: Optional[str] = Field(default=None, max_length=4096, description='Where the evidence is kept; required when the outcome is a finding or an objective met.')
    blocked_reason: Optional[str] = Field(default=None, max_length=2000, description='Why it is blocked; required when blocking.')
    expected_revision: int = Field(ge=1, description='The plan revision this change is built on.')


class FactRecord(Schema):
    """
    Record a fact a completed objective produced, backed by evidence.
    """

    fact_key: Key = Field(description='The fact id, unique within the plan.')
    producer_key: Key = Field(description='The completed objective that produced it; it must declare the fact in produces_fact_ids.')
    evidence_path: str = Field(min_length=1, max_length=4096, description='Where the evidence for the fact is kept.')
    expected_revision: int = Field(ge=1, description='The plan revision this change is built on.')


class FactRevoke(Schema):
    """
    Withdraw a fact. Every objective that depended on it and has no other
    route becomes blocked, transitively.
    """

    reason: str = Field(min_length=1, max_length=2000, description='Why the fact no longer holds.')
    expected_revision: int = Field(ge=1, description='The plan revision this change is built on.')


class ObjectiveRead(ReadSchema):
    """
    One objective as the API returns it.
    """

    key: str = Field(validation_alias='obj_key', serialization_alias='key')
    title: str
    phase: Optional[str] = None
    priority: int = 0
    parent_key: Optional[str] = None
    blocked_by: List[str] = Field(default_factory=list)
    any_of: List[List[str]] = Field(default_factory=list)
    required_fact_ids: List[str] = Field(default_factory=list)
    produces_fact_ids: List[str] = Field(default_factory=list)
    status: Status
    outcome: Optional[Outcome] = None
    severity: Optional[str] = None
    evidence_path: Optional[str] = None
    blocked_reason: Optional[str] = None


class FactRead(ReadSchema):
    """
    One recorded fact as the API returns it.
    """

    fact_key: str
    producer_key: str
    evidence_path: str
    revoked: bool = False
    revoked_reason: Optional[str] = None


class PlanRead(ReadSchema):
    """
    An operation plan as the API returns it.
    """

    id: int
    conversation_id: Optional[int] = None
    target_id: Optional[int] = None
    goal: Optional[str] = None
    status: str
    revision: int
    created_at: Optional[UTCDateTime] = Field(default=None, description='When the plan was committed.')
    updated_at: Optional[UTCDateTime] = Field(default=None, description='When the plan last changed — a dispatch, a recorded fact, a replan — so a list can order by last movement. None until the first change after it was committed.')
    objectives: List[ObjectiveRead] = Field(default_factory=list)
    facts: List[FactRead] = Field(default_factory=list)
    ready: List[str] = Field(default_factory=list, description='Objective keys the orchestrator may dispatch now.')


class ObjectiveBrief(Schema):
    """
    A bounded hand-off for one ready objective: what to do, the won state
    it starts with, and what to record when it is done. An executor needs
    nothing else to carry the objective out inside the engagement rules.
    """

    objective: str = Field(description='The objective key.')
    title: str
    phase: Optional[str] = None
    priority: int = 0
    inputs: Dict[str, str] = Field(default_factory=dict, description='Required facts that hold, as fact id to evidence path — the won state to build on.')
    produces: List[str] = Field(default_factory=list, description='Fact ids to record on completion.')
    outcomes: List[str] = Field(default_factory=list, description='The typed outcomes the objective may complete with.')
    evidence_required_for: List[str] = Field(default_factory=list, description='The outcomes that need an evidence path.')
    note: Optional[str] = Field(default=None, description='Any standing note on the objective, such as why it was last blocked.')


class FrontierRead(Schema):
    """
    The ready frontier in dispatch order, each objective with its brief.
    """

    plan_id: int
    revision: int
    ready: List[ObjectiveBrief] = Field(default_factory=list)


class DispatchRequest(Schema):
    """
    Dispatch the next ready objective of a plan.
    """

    expected_revision: int = Field(ge=1, description='The plan revision this dispatch is built on.')


class DispatchRead(Schema):
    """
    The objective just dispatched, with its brief, and the plan as it is now.
    """

    brief: ObjectiveBrief
    plan: PlanRead


class AttackPathLink(Schema):
    """
    One step of an attack path: a proven objective and the won state it
    received from the step before.
    """

    objective: str
    title: str
    outcome: str
    evidence_path: str
    severity: Optional[str] = Field(default=None, description='Severity of this link, when it recorded one.')
    tactic: Optional[str] = Field(default=None, description='The ATT&CK tactic this link belongs to, if its phase names one.')
    via_facts: List[str] = Field(default_factory=list, description='The facts this link received from the previous one — the control that rules out coincidence.')


class AttackPath(Schema):
    """
    One attack path: a chain of proven objectives composing a higher
    outcome, from the first link to the terminal one.
    """

    length: int = Field(description='Number of links in the chain.')
    terminal: str = Field(description='The objective key the chain composes to.')
    severity: Optional[str] = Field(default=None, description='The severity the chain composes: the worst link, raised one level when it crosses three or more ATT&CK tactics.')
    links: List[AttackPathLink] = Field(default_factory=list)


class ChainReachRead(Schema):
    """
    How far the plan's deepest attack path reaches along the kill chain.
    """

    tactics: List[str] = Field(default_factory=list, description='The distinct ATT&CK tactics the deepest path touches, in kill-chain order.')
    first: Optional[str] = Field(default=None, description='The earliest tactic it touches.')
    last: Optional[str] = Field(default=None, description='The furthest tactic it touches.')
    span: int = Field(default=0, description='How many distinct tactics it touches.')
    from_entry: bool = Field(default=False, description='It starts at the way in — reconnaissance, resource development or initial access.')
    reaches_impact: bool = Field(default=False, description='It reaches Impact, the objective itself.')
    complete: bool = Field(default=False, description='It runs from the entry all the way to impact — a demonstrated end-to-end attack, not a fragment.')


class AttackPathsRead(Schema):
    """
    The attack paths a plan composes, longest first.
    """

    plan_id: int
    paths: List[AttackPath] = Field(default_factory=list)
    reach: Optional[ChainReachRead] = Field(default=None, description='The kill-chain reach of the deepest path, or null when there are no paths.')


class BlockerRead(Schema):
    """
    One objective still in the way, and what it waits on.
    """

    objective: str
    title: str
    status: str
    reason: str


class ProgressRead(Schema):
    """
    Where a plan stands: counts, the ready frontier, the single state word an
    operator acts on, and what each remaining objective waits on.
    """

    plan_id: int
    total: int
    pending: int
    active: int
    blocked: int
    completed: int
    cancelled: int
    proven: int
    ready: List[str] = Field(default_factory=list)
    done: bool
    won: bool
    stuck: bool
    state: str = Field(description='empty, won, done, active, ready or stuck.')
    severity: Optional[str] = Field(default=None, description='The worst severity the plan has reached, attack-path composition included; null when nothing proven carries one.')
    blockers: List[BlockerRead] = Field(default_factory=list)


class CapacityRead(Schema):
    """
    What a plan may dispatch right now: free concurrency slots, the ready
    objectives that fill them, and each concurrent line's share of a shared
    request budget.
    """

    plan_id: int
    active: int
    max_active: int
    slots: int
    dispatchable: List[str] = Field(default_factory=list, description='Ready objectives that fit the free slots, in dispatch order — independent, so they may run in parallel.')
    lanes: int
    per_objective_requests: Optional[int] = Field(default=None, description='The shared request budget divided evenly among the lanes; null when no budget was given or there are no lanes.')


class PlaybookRead(Schema):
    """
    A methodology playbook: a ready-to-commit plan template for a kind of
    engagement.
    """

    id: str
    title: str
    description: str
    objective_count: int
    phases: List[str] = Field(default_factory=list, description='The ATT&CK tactics the playbook covers, in kill-chain order.')


class PlaybookCommit(Schema):
    """
    Commit a new plan from a playbook.
    """

    playbook: Key = Field(description='The playbook id, from the catalogue.')
    goal: Optional[Annotated[str, StringConstraints(max_length=4000, strip_whitespace=True)]] = Field(default=None, description='What this operation is for, in your words.')
    conversation_id: Optional[int] = Field(default=None, ge=1)
    target_id: Optional[int] = Field(default=None, ge=1)


class SinkSpec(Schema):
    """
    One static-analysis sink to confirm dynamically: a tainted value reaching
    a dangerous call in the source, as a source-code scan reported it.
    """

    title: Title = Field(description='What the static scan called the weakness.')
    cwe: Annotated[str, StringConstraints(min_length=1, max_length=20, strip_whitespace=True)] = Field(description='The CWE id, e.g. CWE-89; places the confirmation in a kill-chain phase.')
    file: Annotated[str, StringConstraints(min_length=1, max_length=1024, strip_whitespace=True)] = Field(description='The source file the sink is in.')
    line: int = Field(ge=1, description='The line of the dangerous call.')
    affected_url: Optional[Annotated[str, StringConstraints(max_length=2048, strip_whitespace=True)]] = Field(default=None, description='The URL the sink is reached through; a sink with none is skipped, as there is nothing to confirm it against.')
    affected_parameter: Optional[Annotated[str, StringConstraints(max_length=255, strip_whitespace=True)]] = Field(default=None, description='The request parameter that carries the tainted value, when known.')
    severity: Severity = Field(default='medium', description="The static scan's severity, which sets the confirmation's priority.")


class SinkCommit(Schema):
    """
    Commit a new plan that confirms static-analysis sinks dynamically — the
    SAST↔DAST bridge: each sink that names an endpoint becomes an objective to
    prove that weakness on the running application.
    """

    sinks: List[SinkSpec] = Field(min_length=1, description='The static sinks to bridge into confirmation objectives.')
    goal: Optional[Annotated[str, StringConstraints(max_length=4000, strip_whitespace=True)]] = Field(default=None, description='What this operation is for, in your words.')
    conversation_id: Optional[int] = Field(default=None, ge=1)
    target_id: Optional[int] = Field(default=None, ge=1)


class FindingCommit(Schema):
    """
    Commit a plan that confirms stored static findings dynamically — the
    SAST→DAST bridge driven from findings already in the store rather than from
    sinks passed in. The matching findings are read; the findings store is not
    changed. A target or a scan must be named, so the bridge works from a
    bounded set rather than every finding in the workspace.
    """

    target_id: Optional[int] = Field(default=None, ge=1, description="Confirm this target's stored findings.")
    scan_id: Optional[int] = Field(default=None, ge=1, description="Confirm the findings of this scan.")
    goal: Optional[Annotated[str, StringConstraints(max_length=4000, strip_whitespace=True)]] = Field(default=None, description='What this operation is for, in your words.')
    conversation_id: Optional[int] = Field(default=None, ge=1)

    @model_validator(mode='after')
    def _needs_a_scope(self) -> 'FindingCommit':
        if self.target_id is None and self.scan_id is None:
            raise ValueError('name a target_id or a scan_id to read findings from')

        return self


class TacticCoverageRead(Schema):
    """
    One kill-chain tactic's standing in the plan.
    """

    tactic: str
    title: str
    status: str = Field(description='proven, attempted, planned or absent.')
    total: int = 0
    proven: int = 0
    attempted: int = 0
    pending: int = 0
    objectives: List[str] = Field(default_factory=list)


class CoverageRead(Schema):
    """
    Kill-chain coverage: the MITRE ATT&CK tactics in kill-chain order, each
    with its standing, and a bucket for objectives whose phase names none.
    """

    plan_id: int
    tactics: List[TacticCoverageRead] = Field(default_factory=list)
    untagged: TacticCoverageRead
