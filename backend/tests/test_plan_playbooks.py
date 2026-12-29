"""
Playbooks: every shipped methodology template is a valid, committable graph
— unique ids, resolvable prerequisites, every required fact produced, no
cycles — and every objective's phase names a real ATT&CK tactic so the plan
reads as kill-chain progress from the start.
"""

import pytest

from app.core.plan import Objective, Prereqs, normalize, validate
from app.core.plan.playbooks import PLAYBOOKS, all_playbooks, get


def core(objective: dict) -> Objective:
    prereqs = objective['prereqs']

    return Objective(
        id=objective['key'],
        title=objective['title'],
        phase=objective['phase'],
        priority=objective['priority'],
        parent_id=objective['parent_key'],
        produces_fact_ids=tuple(objective['produces_fact_ids']),
        prereqs=Prereqs(
            blocked_by=tuple(prereqs['blocked_by']),
            any_of=tuple(tuple(group) for group in prereqs['any_of']),
            required_fact_ids=tuple(prereqs['required_fact_ids']),
        ),
    )


@pytest.mark.parametrize('playbook', PLAYBOOKS, ids=[playbook.id for playbook in PLAYBOOKS])
def test_a_playbook_is_a_valid_graph(playbook) -> None:
    objectives = [core(objective) for objective in playbook.objectives]

    validate(objectives)  # raises on a malformed graph

    assert len(objectives) >= 3
    assert len({objective.id for objective in objectives}) == len(objectives)


@pytest.mark.parametrize('playbook', PLAYBOOKS, ids=[playbook.id for playbook in PLAYBOOKS])
def test_every_objective_names_a_real_tactic(playbook) -> None:
    for objective in playbook.objectives:
        assert normalize(objective['phase']) is not None, objective['key']


def test_the_catalogue_is_addressable() -> None:
    assert {playbook.id for playbook in all_playbooks()} == {'web-app', 'api', 'external-network', 'supply-chain', 'authentication', 'cloud', 'mobile'}
    assert get('web-app').title == 'Web application assessment'
    assert get('nope') is None
