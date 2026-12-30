"""
Operation-plan use cases: a committed plan reports its ready frontier,
dispatching and completing an objective unblocks its dependents, recording
and revoking facts moves the dependents that rely on them, a replan may
rework pending work but not rewrite or drop work already under way, and a
change built on a stale revision is refused.
"""

import pytest

from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.core.events import InMemoryEventBus
from app.core.exceptions import ConflictError, InvalidStateError, InvalidValueError, NotFoundError
from app.database import Base, build_engine
from app.models import Finding, Severity, Target
from app.repositories import FindingFilter
from app.schemas.plan import (
    DispatchRequest,
    FactRecord,
    FactRevoke,
    FindingCommit,
    ObjectiveSpec,
    ObjectiveUpdate,
    PlanCommit,
    PrereqsSpec,
)
from app.services.plan_service import PlanService


@pytest.fixture
async def service(database_url: str):
    engine = build_engine(database_url)

    async with engine.begin() as connection:
        await connection.run_sync(Base.metadata.create_all)

    factory = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)

    async with factory() as session:
        yield PlanService(session, InMemoryEventBus())

    await engine.dispose()


def spec(key: str, blocked_by=(), any_of=(), required=(), produces=(), parent=None, title=None) -> ObjectiveSpec:
    return ObjectiveSpec(
        key=key,
        title=title or key.title(),
        prereqs=PrereqsSpec(blocked_by=list(blocked_by), any_of=[list(group) for group in any_of], required_fact_ids=list(required)),
        produces_fact_ids=list(produces),
        parent_key=parent,
    )


def by_key(plan):
    return {objective.key: objective for objective in plan.objectives}


async def test_a_committed_plan_reports_its_ready_frontier(service: PlanService) -> None:
    plan = await service.create(PlanCommit(objectives=[
        spec('recon'),
        spec('exploit', blocked_by=('recon',)),
    ]))

    assert plan.revision == 1
    assert plan.ready == ['recon']

    objectives = by_key(plan)
    assert objectives['recon'].status.value == 'pending'
    assert objectives['exploit'].status.value == 'blocked'


async def test_a_plan_reports_when_it_was_committed_and_last_moved(service: PlanService) -> None:
    # The list view orders plans by last movement, so the read surface carries
    # a commit time and a last-changed time. updated_at is None until the first
    # change, then advances past created_at when the plan moves.
    plan = await service.create(PlanCommit(objectives=[spec('recon')]))

    assert plan.created_at is not None
    assert plan.updated_at is None  # committed, not yet moved

    moved = await service.update_objective(
        plan.id, 'recon', ObjectiveUpdate(status='active', expected_revision=plan.revision),
    )

    assert moved.created_at == plan.created_at  # commit time is stable
    assert moved.updated_at is not None
    assert moved.updated_at >= moved.created_at


async def test_a_malformed_graph_is_refused(service: PlanService) -> None:
    with pytest.raises(InvalidValueError):
        await service.create(PlanCommit(objectives=[spec('a', blocked_by=('ghost',))]))


async def test_completing_an_objective_unblocks_its_dependent(service: PlanService) -> None:
    plan = await service.create(PlanCommit(objectives=[spec('recon'), spec('exploit', blocked_by=('recon',))]))

    plan = await service.update_objective(plan.id, 'recon', ObjectiveUpdate(status='active', expected_revision=plan.revision))
    plan = await service.update_objective(plan.id, 'recon', ObjectiveUpdate(status='completed', outcome='no-finding', expected_revision=plan.revision))

    assert by_key(plan)['recon'].status.value == 'completed'
    assert plan.ready == ['exploit']


async def test_an_objective_is_not_dispatched_before_it_is_ready(service: PlanService) -> None:
    plan = await service.create(PlanCommit(objectives=[spec('recon'), spec('exploit', blocked_by=('recon',))]))

    with pytest.raises(InvalidStateError):
        await service.update_objective(plan.id, 'exploit', ObjectiveUpdate(status='active', expected_revision=plan.revision))


async def test_a_plan_is_committed_from_stored_findings(service: PlanService) -> None:
    # The SAST→DAST bridge driven from the findings store: read-only.
    target = Target(identifier='shop.test')
    confirmable = Finding(
        title='SQL injection', target=target, cwe_id='CWE-89', severity=Severity.HIGH, source='scan',
        affected_url='app/views/orders.py', affected_parameter='order_view',
        evidence={'file': 'app/views/orders.py', 'line': 42, 'url': 'https://shop.test/orders', 'parameter': 'id'},
    )
    no_endpoint = Finding(
        title='Path traversal', target=target, cwe_id='CWE-22', severity=Severity.MEDIUM, source='scan',
        affected_url='app/files.py:88', evidence={},
    )

    service.session.add_all([target, confirmable, no_endpoint])
    await service.session.commit()

    plan = await service.from_findings(FindingCommit(target_id=target.id, goal='Confirm stored SAST hits'))

    assert plan.goal == 'Confirm stored SAST hits'
    # Only the finding with a live endpoint becomes an objective; the one with
    # a source line but no endpoint is left out, and the store is untouched.
    assert len(plan.objectives) == 1
    assert plan.objectives[0].produces_fact_ids == ['sink:app/views/orders.py:42']
    assert plan.ready == [plan.objectives[0].key]
    assert (await service.findings.list_all(FindingFilter(target_id=target.id))).__len__() == 2


async def test_findings_with_no_confirmable_sink_are_refused(service: PlanService) -> None:
    target = Target(identifier='empty.test')
    # A source finding with no endpoint and no structured line: nothing to confirm.
    service.session.add_all([target, Finding(title='x', target=target, cwe_id='CWE-78', affected_url='app/jobs/run.py', evidence={})])
    await service.session.commit()

    with pytest.raises(InvalidValueError):
        await service.from_findings(FindingCommit(target_id=target.id))


async def test_a_finding_commit_needs_a_target_or_scan() -> None:
    with pytest.raises(ValueError):
        FindingCommit()


async def test_completing_with_a_finding_needs_evidence(service: PlanService) -> None:
    plan = await service.create(PlanCommit(objectives=[spec('recon')]))

    plan = await service.update_objective(plan.id, 'recon', ObjectiveUpdate(status='active', expected_revision=plan.revision))

    with pytest.raises(InvalidValueError):
        await service.update_objective(plan.id, 'recon', ObjectiveUpdate(status='completed', outcome='finding', expected_revision=plan.revision))


async def test_facts_gate_and_ungate_a_dependent(service: PlanService) -> None:
    plan = await service.create(PlanCommit(objectives=[
        spec('login', produces=('creds',)),
        spec('pivot', required=('creds',)),
    ]))

    plan = await service.update_objective(plan.id, 'login', ObjectiveUpdate(status='active', expected_revision=plan.revision))
    plan = await service.update_objective(plan.id, 'login', ObjectiveUpdate(status='completed', outcome='objective-met', evidence_path='/workspace/login.json', expected_revision=plan.revision))

    # Producer completed but the fact is not recorded yet: dependent stays blocked.
    assert 'pivot' not in plan.ready

    plan = await service.record_fact(plan.id, FactRecord(fact_key='creds', producer_key='login', evidence_path='/workspace/creds.json', expected_revision=plan.revision))
    assert plan.ready == ['pivot']

    # Revoking the fact blocks the still-pending dependent again.
    plan = await service.revoke_fact(plan.id, 'creds', FactRevoke(reason='session expired', expected_revision=plan.revision))
    assert 'pivot' not in plan.ready
    assert by_key(plan)['pivot'].status.value == 'blocked'


async def test_revoking_evidence_undoes_a_completed_dependent(service: PlanService) -> None:
    plan = await service.create(PlanCommit(objectives=[
        spec('login', produces=('creds',)),
        spec('pivot', required=('creds',)),
    ]))

    plan = await service.update_objective(plan.id, 'login', ObjectiveUpdate(status='active', expected_revision=plan.revision))
    plan = await service.update_objective(plan.id, 'login', ObjectiveUpdate(status='completed', outcome='no-finding', expected_revision=plan.revision))
    plan = await service.record_fact(plan.id, FactRecord(fact_key='creds', producer_key='login', evidence_path='/workspace/creds.json', expected_revision=plan.revision))

    # Pivot runs and completes on the strength of the fact.
    plan = await service.update_objective(plan.id, 'pivot', ObjectiveUpdate(status='active', expected_revision=plan.revision))
    plan = await service.update_objective(plan.id, 'pivot', ObjectiveUpdate(status='completed', outcome='finding', evidence_path='/workspace/pivot.json', expected_revision=plan.revision))

    # Revoking the fact undoes the completed dependent: blocked, reason stated, outcome cleared.
    plan = await service.revoke_fact(plan.id, 'creds', FactRevoke(reason='creds rotated', expected_revision=plan.revision))

    pivot = by_key(plan)['pivot']
    assert pivot.status.value == 'blocked'
    assert pivot.blocked_reason == 'evidence revoked: creds rotated'
    assert pivot.outcome is None


async def test_recording_a_fact_needs_a_declared_completed_producer(service: PlanService) -> None:
    plan = await service.create(PlanCommit(objectives=[spec('login', produces=('creds',)), spec('other')]))

    # Producer has not completed.
    with pytest.raises(InvalidStateError):
        await service.record_fact(plan.id, FactRecord(fact_key='creds', producer_key='login', evidence_path='/e', expected_revision=plan.revision))

    plan = await service.update_objective(plan.id, 'login', ObjectiveUpdate(status='active', expected_revision=plan.revision))
    plan = await service.update_objective(plan.id, 'login', ObjectiveUpdate(status='completed', outcome='no-finding', expected_revision=plan.revision))

    # 'other' does not declare the fact.
    plan = await service.update_objective(plan.id, 'other', ObjectiveUpdate(status='active', expected_revision=plan.revision))
    plan = await service.update_objective(plan.id, 'other', ObjectiveUpdate(status='completed', outcome='no-finding', expected_revision=plan.revision))

    with pytest.raises(InvalidValueError):
        await service.record_fact(plan.id, FactRecord(fact_key='creds', producer_key='other', evidence_path='/e', expected_revision=plan.revision))


async def test_a_stale_revision_is_refused(service: PlanService) -> None:
    plan = await service.create(PlanCommit(objectives=[spec('recon')]))

    await service.update_objective(plan.id, 'recon', ObjectiveUpdate(status='active', expected_revision=plan.revision))

    # The plan has moved to revision 2; a change built on revision 1 is refused.
    with pytest.raises(ConflictError):
        await service.update_objective(plan.id, 'recon', ObjectiveUpdate(status='completed', outcome='no-finding', expected_revision=1))


async def test_a_replan_reworks_pending_but_not_work_under_way(service: PlanService) -> None:
    plan = await service.create(PlanCommit(objectives=[
        spec('recon'),
        spec('exploit', blocked_by=('recon',)),
        spec('report', blocked_by=('exploit',)),
    ]))

    plan = await service.update_objective(plan.id, 'recon', ObjectiveUpdate(status='active', expected_revision=plan.revision))

    # A replan may drop a pending objective and add a new one, and change a
    # pending objective's prerequisites, while carrying the active one along.
    plan = await service.replan(plan.id, PlanCommit(
        objectives=[
            spec('recon'),
            spec('exploit', blocked_by=('recon',)),
            spec('triage', blocked_by=('recon',)),
        ],
        expected_revision=plan.revision,
    ))

    keys = set(by_key(plan))
    assert keys == {'recon', 'exploit', 'triage'}
    assert by_key(plan)['recon'].status.value == 'active'
    assert plan.revision == 3

    # Dropping the active objective is refused.
    with pytest.raises(InvalidStateError):
        await service.replan(plan.id, PlanCommit(objectives=[spec('exploit'), spec('triage')], expected_revision=plan.revision))

    # Rewriting the active objective's prerequisites is refused.
    with pytest.raises(InvalidStateError):
        await service.replan(plan.id, PlanCommit(
            objectives=[spec('recon', produces=('loot',)), spec('exploit'), spec('triage')],
            expected_revision=plan.revision,
        ))


async def test_a_missing_plan_or_objective_is_not_found(service: PlanService) -> None:
    with pytest.raises(NotFoundError):
        await service.get(9999)

    plan = await service.create(PlanCommit(objectives=[spec('recon')]))

    with pytest.raises(NotFoundError):
        await service.update_objective(plan.id, 'ghost', ObjectiveUpdate(status='active', expected_revision=plan.revision))


async def test_dispatches_made_at_the_same_moment_hand_out_an_objective_once(service: PlanService, monkeypatch: pytest.MonkeyPatch) -> None:
    """
    Two agents read the same revision and both dispatch: the second is
    refused by the database, although both named the right one.
    """

    plan = await service.create(PlanCommit(objectives=[spec('recon')]))
    load = service._load

    async with AsyncSession(service.session.bind, expire_on_commit=False) as session:
        other = PlanService(session, InMemoryEventBus())

        async def overtaken(plan_id: int):
            monkeypatch.setattr(service, '_load', load)
            read = await load(plan_id)
            await service.session.commit()
            await other.dispatch(plan_id, DispatchRequest(expected_revision=1))

            return read

        monkeypatch.setattr(service, '_load', overtaken)

        with pytest.raises(ConflictError):
            await service.dispatch(plan.id, DispatchRequest(expected_revision=1))

    stored = await service.get(plan.id)

    assert stored.revision == 2 and by_key(stored)['recon'].status.value == 'active'
