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
    sinks_from_findings,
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


# Stored findings, as `app.core.findings` reports them, in the shapes the
# adapter has to read: a structured evidence block, a SARIF `file:line`
# location, a source flow with no line, and a finding with no CWE.
FINDINGS = [
    # Structured evidence wins: file+line and the live endpoint both come from it.
    {'title': 'SQL injection', 'cwe_id': 'CWE-89', 'severity': 'high',
     'affected_url': 'app/views/orders.py', 'affected_parameter': 'order_view',
     'evidence': {'file': 'app/views/orders.py', 'line': 42, 'url': 'https://shop.test/orders', 'parameter': 'id'}},
    # SARIF location: the source line is the `file:line` affected_url; the live
    # endpoint is only in the evidence block.
    {'title': 'Reflected XSS', 'cwe_id': 'CWE-79', 'severity': 'medium',
     'affected_url': 'app/views/search.py:17', 'affected_parameter': None,
     'evidence': {'url': 'https://shop.test/search', 'parameter': 'q'}},
    # A source flow with the file in affected_url but no structured line: there
    # is no source line to anchor to, so it is dropped rather than fabricated.
    {'title': 'Command injection', 'cwe_id': 'CWE-78', 'severity': 'high',
     'affected_url': 'app/jobs/run.py', 'affected_parameter': 'run', 'evidence': {}},
    # No CWE: cannot be placed in a phase, so dropped.
    {'title': 'Something', 'cwe_id': None, 'severity': 'low',
     'affected_url': 'app/x.py:3', 'affected_parameter': None, 'evidence': {}},
    # A source line but no endpoint the scan could follow: a sink is still made,
    # and `objectives_from_sinks` is the one place that skips it.
    {'title': 'Path traversal', 'cwe_id': 'CWE-22', 'severity': 'medium',
     'affected_url': 'app/files.py:88', 'affected_parameter': None, 'evidence': {}},
]


def test_stored_findings_project_into_sinks_read_only() -> None:
    sinks = sinks_from_findings(FINDINGS)

    # The no-line flow and the CWE-less finding are dropped; three remain.
    assert len(sinks) == 3

    by_file = {s.file: s for s in sinks}

    # Structured evidence wins over the source-file affected_url.
    sqli = by_file['app/views/orders.py']
    assert (sqli.cwe, sqli.line) == ('CWE-89', 42)
    assert sqli.affected_url == 'https://shop.test/orders'
    assert sqli.affected_parameter == 'id'          # the evidence parameter, not the function
    assert sqli.severity == 'high'

    # SARIF: file and line read from the `file:line` location, endpoint from evidence.
    xss = by_file['app/views/search.py']
    assert xss.line == 17
    assert xss.affected_url == 'https://shop.test/search'

    # A source sink with no endpoint keeps its line but carries no URL.
    traversal = by_file['app/files.py']
    assert (traversal.line, traversal.affected_url) == (88, None)


def test_the_projection_feeds_the_existing_bridge() -> None:
    # The whole round trip: findings -> sinks -> endpoint-confirmation objectives.
    objectives = objectives_from_sinks(sinks_from_findings(FINDINGS))

    # Only the two sinks that name an endpoint become objectives; the
    # endpoint-less traversal sink is skipped by the one rule that owns that.
    assert len(objectives) == 2
    assert {o['produces_fact_ids'][0] for o in objectives} == {
        'sink:app/views/orders.py:42', 'sink:app/views/search.py:17',
    }


def test_nothing_confirmable_projects_to_no_sinks() -> None:
    # Findings with neither a source line nor a CWE yield nothing to bridge.
    assert sinks_from_findings(FINDINGS[2:4]) == []


def test_a_source_code_finding_reads_its_location_from_evidence_code() -> None:
    # A source-code scan keeps the file and line in the evidence.code block
    # (app.core.findings.formats.source), not at the top level; the projection
    # reads them there and ties the sink to that exact line.
    records = [{
        'title': 'Command injection', 'cwe_id': 'CWE-78', 'severity': 'high',
        'affected_url': 'https://shop.test/run', 'affected_parameter': 'cmd',
        'evidence': {'code': {'place': 'app/jobs/run.py', 'file': 'app/jobs/run.py', 'line': 9, 'commit': 'abc123'}},
    }]

    sink = sinks_from_findings(records)[0]
    assert (sink.file, sink.line) == ('app/jobs/run.py', 9)
    assert sink.affected_url == 'https://shop.test/run'

    # It bridges to a confirmation objective whose fact names that code line.
    objective = objectives_from_sinks(sinks_from_findings(records))[0]
    assert objective['produces_fact_ids'] == ['sink:app/jobs/run.py:9']
