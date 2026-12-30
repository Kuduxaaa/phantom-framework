"""
Operation-plan use cases (`docs/roadmap/m11-autonomous-operations.md`).

A plan is committed, replanned, and moved along here; validation, the ready
frontier and fact invalidation are the pure graph's (`app.core.plan`). Every
committed change bumps the plan's revision, and every change that edits an
existing plan carries the revision it was built on, so a caller holding a
stale view is refused rather than overwriting work that has moved on.

A replan may rework pending or blocked objectives and add new ones, but it
cannot silently rewrite — or drop — an objective that is already active,
completed or cancelled. Completing an objective records a typed outcome and
its evidence; revoking a fact blocks, transitively, every objective that
depended on it and kept no other route.
"""

from typing import Any, Awaitable, Callable, Dict, List, Mapping, Optional, Tuple

from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm.exc import StaleDataError

from app.core.events import EventBus
from app.core.exceptions import ConflictError, InvalidStateError, InvalidValueError, NotFoundError
from app.core.plan import (
    FINAL,
    Fact,
    Objective,
    Outcome,
    Plan,
    Prereqs,
    Status,
    invalidate_fact,
    assess,
    attack_paths,
    best_reach,
    capacity,
    composite_severity,
    coverage,
    normalize,
    ordered_frontier,
    prereqs_satisfied,
    ready_frontier,
    resolved_inputs,
    validate,
)
from app.core.plan import killchain, playbooks
from app.core.plan.bridge import StaticSink, endpoint_of, objectives_from_sinks, sinks_from_findings
from app.core.plan.playbooks import Playbook
from app.models import OperationPlan, PlanFact, PlanObjective
from app.repositories import FindingFilter, FindingRepository, OperationPlanRepository
from app.schemas.plan import (
    AttackPath,
    AttackPathLink,
    AttackPathsRead,
    BlockerRead,
    CapacityRead,
    ChainReachRead,
    CoverageRead,
    ProgressRead,
    DispatchRead,
    TacticCoverageRead,
    DispatchRequest,
    FactRecord,
    FactRevoke,
    FrontierRead,
    ObjectiveBrief,
    ObjectiveSpec,
    ObjectiveUpdate,
    FindingCommit,
    PlanCommit,
    PlaybookCommit,
    PlaybookRead,
    PlanRead,
    SinkCommit,
)
from app.services.base import BaseService
from app.services.route_check import reached_at


EVENT = 'plan.updated'

PREREQ_REASON = 'prerequisites not met'

STRUCTURAL = ('blocked_by', 'any_of', 'required_fact_ids', 'produces_fact_ids', 'parent_key')
"""The fields a replan may not change on an objective already under way."""


class PlanService(BaseService):
    """
    Commit, inspect and advance operation plans.
    """

    def __init__(self, session: AsyncSession, bus: EventBus):
        super().__init__(session, bus)

    @property
    def plans(self) -> OperationPlanRepository:
        """
        Operation-plan repository bound to this unit of work.
        """

        return OperationPlanRepository(self.session)

    @property
    def findings(self) -> FindingRepository:
        """
        Findings repository bound to this unit of work, for reading stored
        findings into the SAST→DAST bridge. The bridge only reads.
        """

        return FindingRepository(self.session)

    # -- reads ---------------------------------------------------------------

    async def get(self, plan_id: int) -> PlanRead:
        """
        One plan with its objectives, facts and ready frontier.

        Raises:
            NotFoundError: If the plan does not exist.
        """

        return self._read(await self._load(plan_id))

    async def list(self, conversation_id: Optional[int] = None, target_id: Optional[int] = None) -> List[PlanRead]:
        """
        Plans, newest first, optionally for one conversation or target.
        """

        return [self._read(plan) for plan in await self.plans.list_all(conversation_id, target_id)]

    async def frontier(self, plan_id: int) -> FrontierRead:
        """
        The ready frontier in dispatch order, each objective with a bounded
        brief: its inputs (the won state it starts with), what it produces,
        and the outcomes it may complete with.

        Raises:
            NotFoundError: If the plan does not exist.
        """

        plan = await self._load(plan_id)
        core = self._core(plan)
        rows = {row.obj_key: row for row in plan.objectives}

        return FrontierRead(
            plan_id = plan.id,
            revision = plan.revision,
            ready = [self._brief(core, rows[key]) for key in ordered_frontier(core)],
        )

    async def attack_paths(self, plan_id: int) -> AttackPathsRead:
        """
        The attack paths the plan composes: the chains of two or more proven
        objectives linked by a carried fact or an explicit prerequisite,
        longest first, each link with its evidence and the facts it received.

        Raises:
            NotFoundError: If the plan does not exist.
        """

        plan = await self._load(plan_id)

        chains = attack_paths(self._core(plan))
        reached = best_reach(chains)

        return AttackPathsRead(
            plan_id = plan.id,
            paths = [
                AttackPath(
                    length = len(chain),
                    terminal = chain[-1].objective,
                    severity = composite_severity(chain),
                    links = [AttackPathLink(objective=link.objective, title=link.title, outcome=link.outcome, evidence_path=link.evidence_path, severity=link.severity, tactic=link.tactic, via_facts=list(link.via_facts)) for link in chain],
                )
                for chain in chains
            ],
            reach = ChainReachRead(
                tactics = reached.tactics, first = reached.first, last = reached.last, span = reached.span,
                from_entry = reached.from_entry, reaches_impact = reached.reaches_impact, complete = reached.complete,
            ) if reached else None,
        )

    async def coverage(self, plan_id: int) -> CoverageRead:
        """
        Kill-chain coverage: the MITRE ATT&CK tactics in kill-chain order,
        each proven, attempted, planned or absent from the plan's
        objectives, with a bucket for objectives whose phase names none.

        Raises:
            NotFoundError: If the plan does not exist.
        """

        plan = await self._load(plan_id)
        tactics, untagged = coverage(self._core(plan))

        def read(entry) -> TacticCoverageRead:
            return TacticCoverageRead(
                tactic = entry.tactic,
                title = entry.title,
                status = entry.status,
                total = entry.total,
                proven = entry.proven,
                attempted = entry.attempted,
                pending = entry.pending,
                objectives = list(entry.objectives),
            )

        return CoverageRead(plan_id=plan.id, tactics=[read(entry) for entry in tactics], untagged=read(untagged))

    async def capacity(self, plan_id: int, max_active: int = 1, request_budget: Optional[int] = None) -> CapacityRead:
        """
        What the plan may dispatch now: free concurrency slots, the ready
        objectives that fit them (independent, so parallel-safe), and each
        concurrent line's fair share of a shared request budget.

        Raises:
            NotFoundError: If the plan does not exist.
        """

        plan = await self._load(plan_id)
        cap = capacity(self._core(plan), max_active=max_active, request_budget=request_budget)

        return CapacityRead(
            plan_id = plan.id,
            active = cap.active,
            max_active = cap.max_active,
            slots = cap.slots,
            dispatchable = list(cap.dispatchable),
            lanes = cap.lanes,
            per_objective_requests = cap.per_objective_requests,
        )

    async def progress(self, plan_id: int) -> ProgressRead:
        """
        Where the plan stands: counts by status, the ready frontier, whether
        it is done, won or stuck, and what each remaining objective waits on
        — the finish gate an autonomous operator reads between dispatches.

        Raises:
            NotFoundError: If the plan does not exist.
        """

        plan = await self._load(plan_id)
        state = assess(self._core(plan))

        return ProgressRead(
            plan_id = plan.id,
            total = state.total,
            pending = state.pending,
            active = state.active,
            blocked = state.blocked,
            completed = state.completed,
            cancelled = state.cancelled,
            proven = state.proven,
            ready = list(state.ready),
            done = state.done,
            won = state.won,
            stuck = state.stuck,
            state = state.state,
            severity = state.severity,
            blockers = [
                BlockerRead(objective=blocker.objective, title=blocker.title, status=blocker.status, reason=blocker.reason)
                for blocker in state.blockers
            ],
        )

    # -- playbooks -----------------------------------------------------------

    async def playbooks(self) -> List[PlaybookRead]:
        """
        The methodology playbooks: ready-to-commit plan templates for
        common engagements.
        """

        return [self._playbook_read(playbook) for playbook in playbooks.all_playbooks()]

    async def from_playbook(self, data: PlaybookCommit) -> PlanRead:
        """
        Commit a new plan from a playbook's objectives.

        Raises:
            NotFoundError: If the playbook id is unknown.
        """

        playbook = playbooks.get(data.playbook)

        if playbook is None:
            raise NotFoundError('Playbook', data.playbook)

        specs = [ObjectiveSpec(**objective) for objective in playbook.objectives]

        return await self.create(PlanCommit(objectives=specs, goal=data.goal, conversation_id=data.conversation_id, target_id=data.target_id))

    async def from_sinks(self, data: SinkCommit) -> PlanRead:
        """
        Commit a new plan that confirms static-analysis sinks dynamically — the
        SAST↔DAST bridge. Each sink that names an endpoint becomes an objective
        to prove that weakness on the running application.

        Raises:
            InvalidValueError: If no sink names an endpoint to confirm against,
                so there is nothing to commit.
        """

        sinks = [
            StaticSink(
                title=sink.title, cwe=sink.cwe, file=sink.file, line=sink.line,
                affected_url=sink.affected_url, affected_parameter=sink.affected_parameter, severity=sink.severity,
            )
            for sink in data.sinks
        ]

        objectives = objectives_from_sinks(sinks)

        if not objectives:
            raise InvalidValueError('No sink names an endpoint to confirm against', details={'field': 'sinks'})

        specs = [ObjectiveSpec(**objective) for objective in objectives]

        return await self.create(PlanCommit(objectives=specs, goal=data.goal, conversation_id=data.conversation_id, target_id=data.target_id))

    async def from_findings(self, data: FindingCommit) -> PlanRead:
        """
        Commit a plan that confirms stored static findings dynamically — the
        SAST→DAST bridge driven from the findings store. The target's (or
        scan's) findings are read, each with a source line is projected into a
        static sink, and each sink that names an endpoint becomes an objective
        to prove that weakness on the running application. A finding of a
        source check has no address of its own; it gets the one at which a
        scan or the proxy really reached the route its function serves, and
        none when nothing did. The findings store is only read, never changed.

        Raises:
            InvalidValueError: If no stored finding yields a sink with an
                endpoint to confirm against, so there is nothing to commit.
        """

        rows = await self.findings.list_all(FindingFilter(target_id=data.target_id, scan_id=data.scan_id))

        records = [
            {
                'title':              row.title,
                'cwe_id':             row.cwe_id,
                'severity':           row.severity.value if row.severity is not None else 'medium',
                'affected_url':       row.affected_url,
                'affected_parameter': row.affected_parameter,
                'evidence':           row.evidence,
            }
            for row in rows
        ]

        known: Dict[Tuple[str, str, str], Optional[str]] = {}

        for row, record in zip(rows, records):
            if endpoint_of(record) is None:
                await self._reached(record, row.target.identifier, known)

        objectives = objectives_from_sinks(sinks_from_findings(records))

        if not objectives:
            raise InvalidValueError('No stored finding names a source sink with an endpoint to confirm against', details={'field': 'findings'})

        specs = [ObjectiveSpec(**objective) for objective in objectives]

        return await self.create(PlanCommit(objectives=specs, goal=data.goal, conversation_id=data.conversation_id, target_id=data.target_id))

    async def _reached(self, record: Dict[str, Any], identifier: str, known: Dict[Tuple[str, str, str], Optional[str]]) -> None:
        """
        Give a source finding the first address its route was reached at. The
        parameter is dropped with it: there it names a function, not an input.

        Args:
            record: The finding; changed in place.
            identifier: Its target's host.
            known: Routes already looked up.
        """

        evidence = record['evidence'] if isinstance(record['evidence'], Mapping) else {}
        code = evidence.get('code') if isinstance(evidence.get('code'), Mapping) else {}

        for route in [code['route']] if code.get('route') else code.get('routes') or []:
            key = (identifier, str(route.get('method')), str(route.get('path')))

            if key not in known:
                known[key] = await reached_at(self.session, identifier, route)

            if known[key] is not None:
                record['evidence'] = {**evidence, 'url': known[key]}
                record['affected_parameter'] = None

                return

    def _playbook_read(self, playbook: Playbook) -> PlaybookRead:
        seen: List[str] = []

        for objective in playbook.objectives:
            tactic = normalize(objective['phase'])

            if tactic and tactic not in seen:
                seen.append(tactic)

        return PlaybookRead(
            id = playbook.id,
            title = playbook.title,
            description = playbook.description,
            objective_count = len(playbook.objectives),
            phases = [tactic for tactic in killchain.ORDER if tactic in seen],
        )

    # -- commit and replan ---------------------------------------------------

    async def create(self, data: PlanCommit) -> PlanRead:
        """
        Commit a new plan from a complete, validated graph.

        Raises:
            InvalidValueError: If the submitted graph is malformed.
        """

        validate([self._spec_to_core(spec) for spec in data.objectives])

        plan = OperationPlan(
            conversation_id=data.conversation_id,
            target_id=data.target_id,
            goal=data.goal,
            status='active',
            revision=1,
        )

        for position, spec in enumerate(data.objectives):
            plan.objectives.append(self._row_from_spec(spec, position))

        self.session.add(plan)

        await self._write(self.session.flush)

        plan = await self._load(plan.id)

        self._reconcile(plan)

        await self._write(self.session.commit)
        await self._announce(plan)

        return self._read(await self._load(plan.id))

    async def replan(self, plan_id: int, data: PlanCommit) -> PlanRead:
        """
        Re-commit a plan's graph. Pending and blocked objectives may be
        reworked and new ones added; objectives already active, completed
        or cancelled must be carried through unchanged.

        Raises:
            NotFoundError: If the plan does not exist.
            ConflictError: If the plan has moved on since expected_revision.
            InvalidValueError: If the submitted graph is malformed.
            InvalidStateError: If a replan would drop or rewrite an
                objective that is already under way.
        """

        plan = await self._load(plan_id)

        self._guard_revision(plan, data.expected_revision)

        validate([self._spec_to_core(spec) for spec in data.objectives])

        existing = {row.obj_key: row for row in plan.objectives}
        specs = {spec.key: spec for spec in data.objectives}

        for key, row in existing.items():
            if Status(row.status) in FINAL or row.status == Status.ACTIVE.value:
                if key not in specs:
                    raise InvalidStateError(f'A replan cannot drop objective {key!r}, which is {row.status}')

                self._guard_unchanged(row, specs[key])

        kept = set()

        for position, spec in enumerate(data.objectives):
            row = existing.get(spec.key)

            if row is None:
                plan.objectives.append(self._row_from_spec(spec, position))
            elif Status(row.status) in FINAL or row.status == Status.ACTIVE.value:
                row.position = position
                row.title = spec.title
                row.phase = spec.phase
                row.priority = spec.priority
            else:
                self._write_spec(row, spec, position)
                row.status = Status.PENDING.value
                row.outcome = None
                row.evidence_path = None
                row.blocked_reason = None

            kept.add(spec.key)

        for key, row in existing.items():
            if key not in kept:
                plan.objectives.remove(row)

        if data.goal is not None:
            plan.goal = data.goal

        plan.revision += 1

        await self._write(self.session.flush)

        plan = await self._load(plan.id)

        self._reconcile(plan)

        await self._write(self.session.commit)
        await self._announce(plan)

        return self._read(await self._load(plan.id))

    # -- advance -------------------------------------------------------------

    async def update_objective(self, plan_id: int, obj_key: str, data: ObjectiveUpdate) -> PlanRead:
        """
        Move one objective along: dispatch, complete, block or cancel it.

        Raises:
            NotFoundError: If the plan or objective does not exist.
            ConflictError: If the plan has moved on since expected_revision.
            InvalidStateError: If the transition is not allowed from the
                objective's current status.
            InvalidValueError: If the target status is unknown here, or a
                completion lacks an outcome, or a block lacks a reason.
        """

        plan = await self._load(plan_id)

        self._guard_revision(plan, data.expected_revision)

        row = self._objective(plan, obj_key)

        if Status(row.status) in FINAL:
            raise InvalidStateError(f'Objective {obj_key!r} is already {row.status}')

        self._transition(plan, row, data)

        plan.revision += 1

        self._reconcile(plan)

        await self._write(self.session.commit)
        await self._announce(plan)

        return self._read(await self._load(plan.id))

    async def dispatch(self, plan_id: int, data: DispatchRequest) -> DispatchRead:
        """
        Dispatch the next ready objective: the highest-priority leaf whose
        prerequisites all hold. It is marked active and returned with its
        brief; the executor carries it out inside the engagement rules and
        reports back with update_objective. The ready check never grants
        scope or authorization — every request still goes through the gate.

        Raises:
            NotFoundError: If the plan does not exist.
            ConflictError: If the plan has moved on since expected_revision.
            InvalidStateError: If no objective is ready to dispatch.
        """

        plan = await self._load(plan_id)

        self._guard_revision(plan, data.expected_revision)

        order = ordered_frontier(self._core(plan))

        if not order:
            raise InvalidStateError('No objective is ready to dispatch')

        row = self._objective(plan, order[0])

        self._transition(plan, row, ObjectiveUpdate(status=Status.ACTIVE, expected_revision=data.expected_revision))

        plan.revision += 1

        self._reconcile(plan)

        await self._write(self.session.commit)
        await self._announce(plan)

        plan = await self._load(plan.id)
        brief = self._brief(self._core(plan), self._objective(plan, row.obj_key))

        return DispatchRead(brief=brief, plan=self._read(plan))

    async def record_fact(self, plan_id: int, data: FactRecord) -> PlanRead:
        """
        Record a fact a completed objective produced.

        Raises:
            NotFoundError: If the plan does not exist.
            ConflictError: If the plan has moved on since expected_revision.
            InvalidValueError: If the producer is unknown or does not
                declare the fact.
            InvalidStateError: If the producer has not completed, or an
                un-revoked fact with that id already exists.
        """

        plan = await self._load(plan_id)

        self._guard_revision(plan, data.expected_revision)

        producer = self._objective(plan, data.producer_key)

        if Status(producer.status) != Status.COMPLETED:
            raise InvalidStateError(f'Objective {data.producer_key!r} has not completed, so it cannot produce a fact')

        if data.fact_key not in (producer.produces_fact_ids or []):
            raise InvalidValueError(f'Objective {data.producer_key!r} does not produce fact {data.fact_key!r}', details={'field': 'fact_key'})

        existing = next((fact for fact in plan.facts if fact.fact_key == data.fact_key), None)

        if existing is not None and not existing.revoked:
            raise InvalidStateError(f'Fact {data.fact_key!r} is already recorded')

        if existing is not None:
            existing.producer_key = data.producer_key
            existing.evidence_path = data.evidence_path
            existing.revoked = False
            existing.revoked_reason = None
        else:
            plan.facts.append(PlanFact(fact_key=data.fact_key, producer_key=data.producer_key, evidence_path=data.evidence_path, revoked=False))

        plan.revision += 1

        self._reconcile(plan)

        await self._write(self.session.commit)
        await self._announce(plan)

        return self._read(await self._load(plan.id))

    async def revoke_fact(self, plan_id: int, fact_key: str, data: FactRevoke) -> PlanRead:
        """
        Withdraw a fact and block every objective that loses its last route.

        Raises:
            NotFoundError: If the plan or fact does not exist.
            ConflictError: If the plan has moved on since expected_revision.
            InvalidStateError: If the fact is already revoked.
        """

        plan = await self._load(plan_id)

        self._guard_revision(plan, data.expected_revision)

        fact = next((candidate for candidate in plan.facts if candidate.fact_key == fact_key), None)

        if fact is None:
            raise NotFoundError('Plan fact', fact_key)

        if fact.revoked:
            raise InvalidStateError(f'Fact {fact_key!r} is already revoked')

        fact.revoked = True
        fact.revoked_reason = data.reason

        blocked = invalidate_fact(self._core(plan), fact_key)
        rows = {row.obj_key: row for row in plan.objectives}

        for key in blocked:
            row = rows[key]
            row.status = Status.BLOCKED.value
            row.outcome = None
            row.blocked_reason = f'evidence revoked: {data.reason}'

        plan.revision += 1

        self._reconcile(plan)

        await self._write(self.session.commit)
        await self._announce(plan)

        return self._read(await self._load(plan.id))

    # -- internals -----------------------------------------------------------

    async def _load(self, plan_id: int) -> OperationPlan:
        plan = await self.plans.loaded(plan_id)

        if plan is None:
            raise NotFoundError('Operation plan', plan_id)

        return plan

    def _objective(self, plan: OperationPlan, obj_key: str) -> PlanObjective:
        row = next((candidate for candidate in plan.objectives if candidate.obj_key == obj_key), None)

        if row is None:
            raise NotFoundError('Plan objective', obj_key)

        return row

    def _guard_revision(self, plan: OperationPlan, expected: Optional[int]) -> None:
        if expected is not None and expected != plan.revision:
            raise ConflictError(f'The plan has moved on; its revision is {plan.revision}', details={'revision': plan.revision})

    async def _write(self, store: Callable[[], Awaitable[None]]) -> None:
        """
        Flush or commit a change to a plan.

        Raises:
            ConflictError: Another change was stored after this one read
                the plan.
        """

        try:
            await store()

        except StaleDataError as error:
            await self.session.rollback()

            raise ConflictError('The plan was changed at the same moment; read it again') from error

    def _guard_unchanged(self, row: PlanObjective, spec: ObjectiveSpec) -> None:
        spec_values = {
            'blocked_by':         [str(key) for key in spec.prereqs.blocked_by],
            'any_of':             [[str(key) for key in group] for group in spec.prereqs.any_of],
            'required_fact_ids':  [str(key) for key in spec.prereqs.required_fact_ids],
            'produces_fact_ids':  [str(key) for key in spec.produces_fact_ids],
            'parent_key':         spec.parent_key,
        }

        for field in STRUCTURAL:
            if (getattr(row, field) or ([] if field != 'parent_key' else None)) != spec_values[field]:
                raise InvalidStateError(f'A replan cannot rewrite objective {row.obj_key!r}, which is {row.status}')

    def _transition(self, plan: OperationPlan, row: PlanObjective, data: ObjectiveUpdate) -> None:
        target = data.status
        current = Status(row.status)

        if target == Status.ACTIVE:
            if current != Status.PENDING:
                raise InvalidStateError(f'Objective {row.obj_key!r} can only be dispatched while pending, not {row.status}')

            if not prereqs_satisfied(self._core(plan), self._core_obj(row)):
                raise InvalidStateError(f'Objective {row.obj_key!r} is not ready: its prerequisites are not met')

            row.status = Status.ACTIVE.value

        elif target == Status.COMPLETED:
            if current not in (Status.PENDING, Status.ACTIVE):
                raise InvalidStateError(f'Objective {row.obj_key!r} cannot be completed from {row.status}')

            if data.outcome is None:
                raise InvalidValueError('Completing an objective needs an outcome', details={'field': 'outcome'})

            if data.outcome in (Outcome.FINDING, Outcome.OBJECTIVE_MET) and not data.evidence_path:
                raise InvalidValueError(f'A {data.outcome.value} outcome needs an evidence path', details={'field': 'evidence_path'})

            row.status = Status.COMPLETED.value
            row.outcome = data.outcome.value
            row.severity = data.severity if data.outcome in (Outcome.FINDING, Outcome.OBJECTIVE_MET) else None
            row.evidence_path = data.evidence_path
            row.blocked_reason = None

        elif target == Status.CANCELLED:
            row.status = Status.CANCELLED.value
            row.blocked_reason = None

        elif target == Status.BLOCKED:
            if not data.blocked_reason:
                raise InvalidValueError('Blocking an objective needs a reason', details={'field': 'blocked_reason'})

            row.status = Status.BLOCKED.value
            row.blocked_reason = data.blocked_reason

        else:
            raise InvalidValueError(f'An objective cannot be moved to {target.value} directly', details={'field': 'status'})

    def _reconcile(self, plan: OperationPlan) -> None:
        """
        Flip each objective the plan still manages between pending and
        blocked by whether its prerequisites hold. An objective that is
        active, completed, cancelled, or blocked for a stated reason is
        left alone.
        """

        core = self._core(plan)
        index = {objective.id: objective for objective in core.objectives}

        for row in plan.objectives:
            manages = row.status == Status.PENDING.value or (row.status == Status.BLOCKED.value and (row.blocked_reason in (None, PREREQ_REASON)))

            if not manages:
                continue

            if prereqs_satisfied(core, index[row.obj_key]):
                row.status = Status.PENDING.value
                row.blocked_reason = None
            else:
                row.status = Status.BLOCKED.value
                row.blocked_reason = PREREQ_REASON

    def _row_from_spec(self, spec: ObjectiveSpec, position: int) -> PlanObjective:
        row = PlanObjective(obj_key=spec.key, status=Status.PENDING.value)

        self._write_spec(row, spec, position)

        return row

    def _write_spec(self, row: PlanObjective, spec: ObjectiveSpec, position: int) -> None:
        row.position = position
        row.title = spec.title
        row.phase = spec.phase
        row.priority = spec.priority
        row.blocked_by = [str(key) for key in spec.prereqs.blocked_by]
        row.any_of = [[str(key) for key in group] for group in spec.prereqs.any_of]
        row.required_fact_ids = [str(key) for key in spec.prereqs.required_fact_ids]
        row.produces_fact_ids = [str(key) for key in spec.produces_fact_ids]
        row.parent_key = spec.parent_key

    def _spec_to_core(self, spec: ObjectiveSpec) -> Objective:
        return Objective(
            id=spec.key,
            title=spec.title,
            prereqs=Prereqs(
                blocked_by=tuple(spec.prereqs.blocked_by),
                any_of=tuple(tuple(group) for group in spec.prereqs.any_of),
                required_fact_ids=tuple(spec.prereqs.required_fact_ids),
            ),
            produces_fact_ids=tuple(spec.produces_fact_ids),
            parent_id=spec.parent_key,
            phase=spec.phase,
            priority=spec.priority,
        )

    def _core_obj(self, row: PlanObjective) -> Objective:
        return Objective(
            id=row.obj_key,
            title=row.title,
            prereqs=Prereqs(
                blocked_by=tuple(row.blocked_by or []),
                any_of=tuple(tuple(group) for group in (row.any_of or [])),
                required_fact_ids=tuple(row.required_fact_ids or []),
            ),
            produces_fact_ids=tuple(row.produces_fact_ids or []),
            parent_id=row.parent_key,
            phase=row.phase,
            priority=row.priority,
            status=Status(row.status),
            outcome=Outcome(row.outcome) if row.outcome else None,
            severity=row.severity,
            evidence_path=row.evidence_path,
            blocked_reason=row.blocked_reason,
        )

    def _core(self, plan: OperationPlan) -> Plan:
        return Plan(
            objectives=[self._core_obj(row) for row in plan.objectives],
            facts=[Fact(id=fact.fact_key, producer_id=fact.producer_key, evidence_path=fact.evidence_path or '', revoked=fact.revoked) for fact in plan.facts],
        )

    def _brief(self, core: Plan, row: PlanObjective) -> ObjectiveBrief:
        return ObjectiveBrief(
            objective = row.obj_key,
            title = row.title,
            phase = row.phase,
            priority = row.priority,
            inputs = resolved_inputs(core, self._core_obj(row)),
            produces = list(row.produces_fact_ids or []),
            outcomes = [outcome.value for outcome in Outcome],
            evidence_required_for = [Outcome.FINDING.value, Outcome.OBJECTIVE_MET.value],
            note = row.blocked_reason,
        )

    def _read(self, plan: OperationPlan) -> PlanRead:
        read = PlanRead.model_validate(plan)
        read.ready = ready_frontier(self._core(plan))

        return read

    async def _announce(self, plan: OperationPlan) -> None:
        await self.announce(EVENT, {'plan_id': plan.id, 'revision': plan.revision})
