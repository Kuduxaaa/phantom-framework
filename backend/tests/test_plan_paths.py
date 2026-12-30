"""
Attack paths: the chain of proven objectives a plan composes, linked by the
facts one carried to the next or by an explicit prerequisite. Only completed
findings and objectives-met are links; a lone finding is not a path, and a
revoked fact breaks the link it carried.
"""

from app.core.plan import Fact, Objective, Outcome, Plan, Prereqs, Status, attack_paths, best_reach, composite_severity


def proven(key: str, outcome: Outcome = Outcome.FINDING, **kwargs) -> Objective:
    return Objective(id=key, title=key.title(), status=Status.COMPLETED, outcome=outcome, evidence_path=f'/workspace/{key}.json', **kwargs)


def test_a_fact_carried_between_findings_is_a_path() -> None:
    plan = Plan(
        [
            proven('sqli', produces_fact_ids=('creds',)),
            proven('idor', prereqs=Prereqs(required_fact_ids=('creds',))),
        ],
        facts=[Fact('creds', 'sqli', '/workspace/creds.json')],
    )

    paths = attack_paths(plan)

    assert len(paths) == 1

    chain = paths[0]
    assert [link.objective for link in chain] == ['sqli', 'idor']
    assert chain[0].via_facts == ()
    assert chain[1].via_facts == ('creds',)  # the won state carried into the second link
    assert chain[1].evidence_path == '/workspace/idor.json'


def test_an_explicit_prerequisite_also_links_findings() -> None:
    plan = Plan([
        proven('recon'),
        proven('exploit', prereqs=Prereqs(blocked_by=('recon',))),
    ])

    assert [link.objective for link in attack_paths(plan)[0]] == ['recon', 'exploit']


def test_a_lone_or_unproven_objective_is_not_a_path() -> None:
    # One finding: no chain.
    assert attack_paths(Plan([proven('only')])) == []

    # A completed-but-no-finding objective is not a link.
    plan = Plan(
        [proven('sqli', produces_fact_ids=('creds',)), Objective(id='idor', title='Idor', status=Status.COMPLETED, outcome=Outcome.NO_FINDING, prereqs=Prereqs(required_fact_ids=('creds',)))],
        facts=[Fact('creds', 'sqli', '/workspace/creds.json')],
    )
    assert attack_paths(plan) == []


def test_a_revoked_fact_breaks_the_link() -> None:
    plan = Plan(
        [proven('sqli', produces_fact_ids=('creds',)), proven('idor', prereqs=Prereqs(required_fact_ids=('creds',)))],
        facts=[Fact('creds', 'sqli', '/workspace/creds.json', revoked=True)],
    )

    # No fact edge and no explicit prerequisite: the two findings are not linked.
    assert attack_paths(plan) == []


def test_the_longest_chain_comes_first() -> None:
    plan = Plan(
        [
            proven('a', produces_fact_ids=('f1',)),
            proven('b', prereqs=Prereqs(required_fact_ids=('f1',)), produces_fact_ids=('f2',)),
            proven('c', prereqs=Prereqs(required_fact_ids=('f2',)), outcome=Outcome.OBJECTIVE_MET),
            proven('x', produces_fact_ids=('g1',)),
            proven('y', prereqs=Prereqs(required_fact_ids=('g1',))),
        ],
        facts=[
            Fact('f1', 'a', '/workspace/f1.json'),
            Fact('f2', 'b', '/workspace/f2.json'),
            Fact('g1', 'x', '/workspace/g1.json'),
        ],
    )

    paths = attack_paths(plan)

    assert [link.objective for link in paths[0]] == ['a', 'b', 'c']
    assert ['x', 'y'] in [[link.objective for link in chain] for chain in paths]


def test_composite_severity_is_the_worst_link() -> None:
    plan = Plan(
        [
            proven('a', produces_fact_ids=('f1',), severity='low', phase='reconnaissance'),
            proven('b', prereqs=Prereqs(required_fact_ids=('f1',)), severity='high', phase='credential-access'),
        ],
        facts=[Fact('f1', 'a', '/workspace/f1.json')],
    )

    chain = attack_paths(plan)[0]
    assert chain[1].severity == 'high'
    assert composite_severity(chain) == 'high'  # two tactics only: no bump


def test_a_cross_tactic_chain_raises_severity_one_level() -> None:
    plan = Plan(
        [
            proven('a', produces_fact_ids=('f1',), severity='medium', phase='reconnaissance'),
            proven('b', prereqs=Prereqs(required_fact_ids=('f1',)), produces_fact_ids=('f2',), severity='high', phase='initial-access'),
            proven('c', prereqs=Prereqs(required_fact_ids=('f2',)), severity='medium', phase='lateral-movement'),
        ],
        facts=[Fact('f1', 'a', '/workspace/f1.json'), Fact('f2', 'b', '/workspace/f2.json')],
    )

    # Three distinct tactics: worst link high, raised to critical.
    assert composite_severity(attack_paths(plan)[0]) == 'critical'


def test_composite_severity_is_none_without_graded_links() -> None:
    plan = Plan(
        [proven('a', produces_fact_ids=('f1',)), proven('b', prereqs=Prereqs(required_fact_ids=('f1',)))],
        facts=[Fact('f1', 'a', '/workspace/f1.json')],
    )

    assert composite_severity(attack_paths(plan)[0]) is None


def test_best_reach_is_the_deepest_demonstrated_chain() -> None:
    # A full chain: initial access -> execution -> privilege escalation -> impact.
    plan = Plan(
        [
            proven('foothold', phase='initial-access', produces_fact_ids=('shell',)),
            proven('exec', phase='execution', prereqs=Prereqs(required_fact_ids=('shell',)), produces_fact_ids=('root',)),
            proven('privesc', phase='privilege-escalation', prereqs=Prereqs(required_fact_ids=('root',)), produces_fact_ids=('admin',)),
            proven('impact', phase='impact', prereqs=Prereqs(required_fact_ids=('admin',))),
        ],
        facts=[
            Fact('shell', 'foothold', '/workspace/shell.json'),
            Fact('root', 'exec', '/workspace/root.json'),
            Fact('admin', 'privesc', '/workspace/admin.json'),
        ],
    )

    reach = best_reach(attack_paths(plan))

    assert reach is not None
    assert reach.complete  # entry through to impact: a demonstrated end-to-end attack
    assert reach.first == 'Initial access' and reach.last == 'Impact'
    assert reach.span == 4


def test_best_reach_is_none_without_a_path() -> None:
    assert best_reach([]) is None


def test_the_longest_chain_survives_the_path_cap(monkeypatch) -> None:
    # Cap the result at one path. The walk finds the short chain s -> x before
    # the longer s -> y -> z; the longest must survive the cap, which means
    # sorting before truncating, not cutting the walk off at MAX_PATHS.
    import app.core.plan.paths as paths_mod
    monkeypatch.setattr(paths_mod, 'MAX_PATHS', 1)

    plan = Plan([
        proven('s'),
        proven('x', prereqs=Prereqs(blocked_by=('s',))),
        proven('y', prereqs=Prereqs(blocked_by=('s',))),
        proven('z', prereqs=Prereqs(blocked_by=('y',))),
    ])

    chains = paths_mod.attack_paths(plan)

    assert len(chains) == 1
    assert [link.objective for link in chains[0]] == ['s', 'y', 'z']
