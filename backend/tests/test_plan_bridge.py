"""
The static-to-dynamic bridge: a source-code sink becomes a plan objective
that confirms it on the endpoint that reaches it, and the proof returns to the
source line. The objectives it emits are a valid committable graph, and
driving one records the sink's code location as the produced fact.
"""

from app.core.plan import (
    Objective,
    Outcome,
    Plan,
    Prereqs,
    StaticSink,
    StepResult,
    drive,
    objectives_from_sinks,
    phase_for,
    sink_fact_id,
    validate,
)


def _core(spec: dict) -> Objective:
    # The same conversion the plan service does, inline for a pure-core test.
    p = spec['prereqs']
    return Objective(
        id=spec['key'],
        title=spec['title'],
        phase=spec['phase'],
        priority=spec['priority'],
        produces_fact_ids=tuple(spec['produces_fact_ids']),
        prereqs=Prereqs(
            blocked_by=tuple(p['blocked_by']),
            any_of=tuple(tuple(g) for g in p['any_of']),
            required_fact_ids=tuple(p['required_fact_ids']),
        ),
    )


SINKS = [
    StaticSink(title='SQL injection in source code', cwe='CWE-89', file='app/views/orders.py', line=42,
               affected_url='https://shop.test/orders', affected_parameter='id', severity='high'),
    StaticSink(title='Reflected XSS in source code', cwe='CWE-79', file='app/views/search.py', line=17,
               affected_url='https://shop.test/search', affected_parameter='q', severity='medium'),
    # No endpoint the scan could follow: nothing to confirm against, so skipped.
    StaticSink(title='Command injection in source code', cwe='CWE-78', file='app/jobs/run.py', line=9,
               severity='high'),
    # The same weakness at the same line reported twice: one objective.
    StaticSink(title='SQL injection in source code', cwe='CWE-89', file='app/views/orders.py', line=42,
               affected_url='https://shop.test/orders', affected_parameter='id', severity='high'),
]


def test_phase_places_a_sink_by_its_weakness_class() -> None:
    assert phase_for('CWE-89') == 'execution'        # injection runs attacker input
    assert phase_for('cwe-79') == 'initial-access'   # XSS starts a foothold (case-insensitive)
    assert phase_for('CWE-918') == 'discovery'       # SSRF probes the internal network
    assert phase_for('CWE-9999') == 'execution'      # unknown class defaults to execution
    assert phase_for(None) == 'execution'


def test_sinks_become_endpoint_confirmation_objectives() -> None:
    objectives = objectives_from_sinks(SINKS)

    # The endpoint-less sink is dropped and the duplicate collapses: two left.
    assert len(objectives) == 2

    sqli = next(o for o in objectives if 'orders' in o['key'])
    assert sqli['phase'] == 'execution'
    assert 'https://shop.test/orders (id)' in sqli['title']
    # The produced fact is the code location, so proving it returns to the line.
    assert sqli['produces_fact_ids'] == ['sink:app/views/orders.py:42']
    # Higher static severity confirms first.
    xss = next(o for o in objectives if 'search' in o['key'])
    assert sqli['priority'] > xss['priority']


def test_the_bridged_objectives_are_a_valid_committable_graph() -> None:
    objectives = objectives_from_sinks(SINKS)
    core = [_core(spec) for spec in objectives]

    validate(core)  # raises if the emitted graph is malformed

    plan = Plan(core)

    # Driving a bridged objective records the dynamic proof against the code line.
    def execute(objective, inputs):
        fact = objective.produces_fact_ids[0]
        return StepResult(outcome=Outcome.FINDING, evidence_path=f'/workspace/{objective.id}.json',
                          severity='high', facts=((fact, f'/workspace/{objective.id}.evidence'),))

    result = drive(plan, execute, max_active=2)

    assert result.progress.state == 'won'
    # The fact now carried by the plan names the source line the static scan flagged.
    assert any(f.id == 'sink:app/views/orders.py:42' for f in plan.facts)
    assert all(sink_fact_id(s) for s in SINKS)  # helper is total
