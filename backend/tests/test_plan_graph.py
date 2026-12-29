"""
The operation-plan graph: a committed graph is validated (no duplicate or
unknown ids, no self-edges, no cycles, every required fact produced), the
ready frontier is the pending leaf objectives whose prerequisites hold, and
revoking a fact blocks the dependents that lose their last route while
leaving those with another route valid.
"""

import pytest

from app.core.exceptions import InvalidValueError
from app.core.plan import (
    Fact,
    Objective,
    Plan,
    Prereqs,
    Status,
    invalidate_fact,
    met_parents,
    ordered_frontier,
    ready_frontier,
    resolved_inputs,
    validate,
)


def obj(id: str, status: Status = Status.PENDING, **kwargs) -> Objective:
    """
    An objective with a title and sensible defaults.
    """

    return Objective(id=id, title=id.title(), status=status, **kwargs)


# --- validation -------------------------------------------------------------


def test_a_well_formed_graph_validates() -> None:
    validate([
        obj('recon'),
        obj('exploit', prereqs=Prereqs(blocked_by=('recon',)), produces_fact_ids=('creds',)),
        obj('pivot', prereqs=Prereqs(required_fact_ids=('creds',))),
    ])


@pytest.mark.parametrize('objectives, field', [
    ([obj('a'), obj('a')], 'id'),
    ([obj('', )], 'id'),
    ([obj('a', prereqs=Prereqs(blocked_by=('ghost',)))], 'prereqs'),
    ([obj('a', prereqs=Prereqs(blocked_by=('a',)))], 'prereqs'),
    ([obj('a', prereqs=Prereqs(any_of=((),)))], 'any_of'),
    ([obj('a', prereqs=Prereqs(required_fact_ids=('nope',)))], 'required_fact_ids'),
    ([obj('a', prereqs=Prereqs(blocked_by=('b',))), obj('b', prereqs=Prereqs(blocked_by=('a',)))], 'prereqs'),
    ([obj('a', parent_id='ghost')], 'parent_id'),
    ([obj('a', parent_id='b'), obj('b', parent_id='a')], 'parent'),
])
def test_a_malformed_graph_is_refused(objectives, field) -> None:
    with pytest.raises(InvalidValueError) as caught:
        validate(objectives)

    assert caught.value.details.get('field') == field


# --- ready frontier ---------------------------------------------------------


def test_the_frontier_is_pending_leaves_with_prerequisites_met() -> None:
    plan = Plan([
        obj('recon', status=Status.COMPLETED),
        obj('a', prereqs=Prereqs(blocked_by=('recon',))),
        obj('b', prereqs=Prereqs(blocked_by=('a',))),
    ])

    assert ready_frontier(plan) == ['a']


def test_any_of_needs_one_completed_member() -> None:
    plan = Plan([obj('x', status=Status.COMPLETED), obj('y'), obj('c', prereqs=Prereqs(any_of=(('x', 'y'),)))])

    assert 'c' in ready_frontier(plan)

    plan = Plan([obj('x'), obj('y'), obj('c', prereqs=Prereqs(any_of=(('x', 'y'),)))])

    assert 'c' not in ready_frontier(plan)


def test_a_required_fact_needs_a_completed_producer_and_evidence() -> None:
    def plan(*facts: Fact) -> Plan:
        return Plan([obj('src', status=Status.COMPLETED, produces_fact_ids=('creds',)), obj('use', prereqs=Prereqs(required_fact_ids=('creds',)))], facts=list(facts))

    # No recorded fact: the dependent is not ready, even though its producer completed.
    assert ready_frontier(plan()) == []

    # A fact with no evidence path does not count.
    assert ready_frontier(plan(Fact('creds', 'src', evidence_path=''))) == []

    # A completed producer and a recorded evidence path make it ready.
    assert ready_frontier(plan(Fact('creds', 'src', evidence_path='/workspace/e.json'))) == ['use']


def test_a_parent_and_a_non_pending_objective_are_not_in_the_frontier() -> None:
    plan = Plan([obj('parent'), obj('child', parent_id='parent'), obj('busy', status=Status.ACTIVE)])

    assert ready_frontier(plan) == ['child']


def test_the_frontier_is_ordered_by_priority_then_commit_order() -> None:
    plan = Plan([
        obj('a', priority=1),
        obj('b', priority=5),
        obj('c', priority=5),
    ])

    # Higher priority first; ties keep commit order.
    assert ordered_frontier(plan) == ['b', 'c', 'a']


def test_resolved_inputs_are_the_required_facts_that_hold() -> None:
    plan = Plan(
        [
            obj('src', status=Status.COMPLETED, produces_fact_ids=('creds', 'host')),
            obj('use', prereqs=Prereqs(required_fact_ids=('creds',))),
        ],
        facts=[
            Fact('creds', 'src', '/workspace/creds.json'),
            Fact('host', 'src', '/workspace/host.json'),
        ],
    )

    # Only the facts the objective requires, mapped to their evidence.
    assert resolved_inputs(plan, plan.objectives[1]) == {'creds': '/workspace/creds.json'}

    # A revoked fact is not an input.
    plan.facts[0].revoked = True
    assert resolved_inputs(plan, plan.objectives[1]) == {}


# --- met parents ------------------------------------------------------------


def test_a_parent_is_met_when_its_children_finish() -> None:
    plan = Plan([obj('p'), obj('c1', parent_id='p', status=Status.COMPLETED), obj('c2', parent_id='p', status=Status.CANCELLED)])

    assert met_parents(plan) == ['p']

    # A still-open child keeps the parent open.
    plan = Plan([obj('p'), obj('c1', parent_id='p', status=Status.COMPLETED), obj('c2', parent_id='p')])
    assert met_parents(plan) == []

    # Every child cancelled is not "met".
    plan = Plan([obj('p'), obj('c1', parent_id='p', status=Status.CANCELLED)])
    assert met_parents(plan) == []


# --- invalidation -----------------------------------------------------------


def test_revoking_a_fact_blocks_its_direct_dependent() -> None:
    plan = Plan(
        [obj('src', status=Status.COMPLETED, produces_fact_ids=('creds',)), obj('use', status=Status.COMPLETED, prereqs=Prereqs(required_fact_ids=('creds',)))],
        facts=[Fact('creds', 'src', '/workspace/e.json')],
    )

    assert invalidate_fact(plan, 'creds') == {'use'}


def test_invalidation_cascades_through_produced_facts() -> None:
    plan = Plan(
        [
            obj('src', status=Status.COMPLETED, produces_fact_ids=('creds',)),
            obj('mid', status=Status.COMPLETED, prereqs=Prereqs(required_fact_ids=('creds',)), produces_fact_ids=('token',)),
            obj('end', status=Status.ACTIVE, prereqs=Prereqs(required_fact_ids=('token',))),
        ],
        facts=[Fact('creds', 'src', '/workspace/c.json'), Fact('token', 'mid', '/workspace/t.json')],
    )

    assert invalidate_fact(plan, 'creds') == {'mid', 'end'}


def test_an_alternative_route_survives_invalidation() -> None:
    plan = Plan(
        [
            obj('src', status=Status.COMPLETED, produces_fact_ids=('creds',)),
            obj('alt', status=Status.COMPLETED),
            obj('weak', status=Status.COMPLETED, prereqs=Prereqs(required_fact_ids=('creds',))),
            obj('robust', status=Status.COMPLETED, prereqs=Prereqs(any_of=(('weak', 'alt'),))),
        ],
        facts=[Fact('creds', 'src', '/workspace/c.json')],
    )

    # 'weak' loses its fact and is blocked; 'robust' keeps 'alt' and stays valid.
    assert invalidate_fact(plan, 'creds') == {'weak'}
