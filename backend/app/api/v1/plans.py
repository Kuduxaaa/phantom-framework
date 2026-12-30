"""
Operation-plan endpoints (`docs/roadmap/m11-autonomous-operations.md`):
the orchestrator's executable work graph for an engagement.

A plan is committed as a complete, validated graph; it reports the ready
frontier — the objectives whose prerequisites all hold — and is advanced
one objective or fact at a time. Every change that edits an existing plan
carries the revision it was built on, so a stale view is refused rather
than overwriting work that has moved on. Progress is streamed over the
realtime channel as `plan.updated`.
"""

from typing import List, Optional

from fastapi import APIRouter, Query, status

from app.api.deps import Plans
from app.schemas.plan import AttackPathsRead, CapacityRead, CoverageRead, DispatchRead, DispatchRequest, FactRecord, FactRevoke, FindingCommit, FrontierRead, ObjectiveUpdate, PlanCommit, PlaybookCommit, PlaybookRead, PlanRead, ProgressRead, SinkCommit


router = APIRouter(prefix='/operation-plans', tags=['plans'])


@router.get('', response_model=List[PlanRead])
async def list_plans(plans: Plans, conversation_id: Optional[int] = None, target_id: Optional[int] = None) -> List[PlanRead]:
    """
    List operation plans, newest first, optionally for one conversation
    or target.
    """

    return await plans.list(conversation_id, target_id)


@router.post('', response_model=PlanRead, status_code=status.HTTP_201_CREATED)
async def create_plan(payload: PlanCommit, plans: Plans) -> PlanRead:
    """
    Commit a new operation plan from a complete, validated graph of
    objectives. The response carries the ready frontier.
    """

    return await plans.create(payload)


@router.get('/playbooks', response_model=List[PlaybookRead])
async def list_playbooks(plans: Plans) -> List[PlaybookRead]:
    """
    The methodology playbooks: ready-to-commit plan templates for common
    engagements (web application, API, external network).
    """

    return await plans.playbooks()


@router.post('/from-playbook', response_model=PlanRead, status_code=status.HTTP_201_CREATED)
async def create_from_playbook(payload: PlaybookCommit, plans: Plans) -> PlanRead:
    """
    Commit a new plan from a playbook's objectives, then replan as the
    operation learns.
    """

    return await plans.from_playbook(payload)


@router.post('/from-sinks', response_model=PlanRead, status_code=status.HTTP_201_CREATED)
async def create_from_sinks(payload: SinkCommit, plans: Plans) -> PlanRead:
    """
    Commit a new plan that confirms static-analysis sinks dynamically — the
    SAST↔DAST bridge. Each sink that names an endpoint becomes an objective to
    prove that weakness on the running application, in its kill-chain phase.
    """

    return await plans.from_sinks(payload)


@router.post('/from-findings', response_model=PlanRead, status_code=status.HTTP_201_CREATED)
async def create_from_findings(payload: FindingCommit, plans: Plans) -> PlanRead:
    """
    Commit a new plan that confirms stored static findings dynamically — the
    SAST↔DAST bridge driven from the findings store. The named target's (or
    scan's) findings are read; each with a source line and an endpoint becomes
    an objective to prove that weakness on the running application. The
    findings store is only read.
    """

    return await plans.from_findings(payload)


@router.get('/{plan_id}', response_model=PlanRead)
async def get_plan(plan_id: int, plans: Plans) -> PlanRead:
    """
    One plan: its objectives, the facts recorded so far, and the ready
    frontier the orchestrator may dispatch now.
    """

    return await plans.get(plan_id)


@router.put('/{plan_id}', response_model=PlanRead)
async def replan(plan_id: int, payload: PlanCommit, plans: Plans) -> PlanRead:
    """
    Re-commit a plan's graph against the revision it was built on. Pending
    and blocked objectives may be reworked and new ones added; objectives
    already active, completed or cancelled are carried through unchanged.
    """

    return await plans.replan(plan_id, payload)


@router.get('/{plan_id}/frontier', response_model=FrontierRead)
async def plan_frontier(plan_id: int, plans: Plans) -> FrontierRead:
    """
    The ready frontier in dispatch order: the objectives whose
    prerequisites all hold, each with a bounded brief — its inputs, what
    it produces and the outcomes it may complete with.
    """

    return await plans.frontier(plan_id)


@router.post('/{plan_id}/dispatch', response_model=DispatchRead)
async def dispatch(plan_id: int, payload: DispatchRequest, plans: Plans) -> DispatchRead:
    """
    Dispatch the next ready objective: mark the highest-priority ready
    objective active and return it with its brief. The executor carries it
    out inside the engagement rules and reports back by updating it.
    """

    return await plans.dispatch(plan_id, payload)


@router.get('/{plan_id}/attack-paths', response_model=AttackPathsRead)
async def attack_paths(plan_id: int, plans: Plans) -> AttackPathsRead:
    """
    The attack paths the plan composes: the chains of two or more proven
    objectives linked by a carried fact or an explicit prerequisite,
    longest first, each link with its evidence and the facts it received.
    """

    return await plans.attack_paths(plan_id)


@router.get('/{plan_id}/capacity', response_model=CapacityRead)
async def capacity(
    plan_id: int,
    plans: Plans,
    max_active: int = Query(default=1, ge=1, le=64, description='The most objectives allowed in flight at once.'),
    request_budget: Optional[int] = Query(default=None, ge=0, description='A shared request budget to divide evenly among the concurrent lines.'),
) -> CapacityRead:
    """
    What the plan may dispatch now: free concurrency slots, the independent
    ready objectives that fill them, and each concurrent line's fair share
    of a shared request budget — so one line cannot starve the rest.
    """

    return await plans.capacity(plan_id, max_active=max_active, request_budget=request_budget)


@router.get('/{plan_id}/progress', response_model=ProgressRead)
async def progress(plan_id: int, plans: Plans) -> ProgressRead:
    """
    Where the plan stands: counts, the ready frontier, the single state word
    (empty, won, done, active, ready or stuck), and what each remaining
    objective waits on — the finish gate an operator reads between
    dispatches.
    """

    return await plans.progress(plan_id)


@router.get('/{plan_id}/coverage', response_model=CoverageRead)
async def coverage(plan_id: int, plans: Plans) -> CoverageRead:
    """
    Kill-chain coverage: the MITRE ATT&CK tactics in kill-chain order, each
    proven, attempted, planned or absent from the plan, so the gaps in the
    chain are visible.
    """

    return await plans.coverage(plan_id)


@router.put('/{plan_id}/objectives/{obj_key}', response_model=PlanRead)
async def update_objective(plan_id: int, obj_key: str, payload: ObjectiveUpdate, plans: Plans) -> PlanRead:
    """
    Move one objective along: dispatch it, complete it with a typed
    outcome and evidence, block it with a reason, or cancel it.
    """

    return await plans.update_objective(plan_id, obj_key, payload)


@router.post('/{plan_id}/facts', response_model=PlanRead, status_code=status.HTTP_201_CREATED)
async def record_fact(plan_id: int, payload: FactRecord, plans: Plans) -> PlanRead:
    """
    Record a fact a completed objective produced, backed by evidence; it
    may unblock objectives that were waiting on it.
    """

    return await plans.record_fact(plan_id, payload)


@router.post('/{plan_id}/facts/{fact_key}/revoke', response_model=PlanRead)
async def revoke_fact(plan_id: int, fact_key: str, payload: FactRevoke, plans: Plans) -> PlanRead:
    """
    Withdraw a fact. Every objective that depended on it and kept no other
    route becomes blocked, transitively.
    """

    return await plans.revoke_fact(plan_id, fact_key, payload)
