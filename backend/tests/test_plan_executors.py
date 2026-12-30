"""
The dispatcher driving a real Phantom tool end to end: the header-scan
executor runs the real `app.core.scanners.headers` detector, so completing an
objective produces a genuine finding with a real severity and a real evidence
file on disk — not a stand-in.
"""

import json

from pathlib import Path

import pytest

from app.core.plan import AgentBrief, Objective, Outcome, Plan, Prereqs, StepResult, access_probe, agent_executor, cmdi_probe, detector_probe, drive, drive_async, header_scan, nosqli_error_probe, nosqli_probe, phpi_probe, redirect_probe, sqli_error_probe, sqli_probe, ssrf_probe, ssti_probe, threaded, traversal_probe, xpathi_error_probe, xpathi_probe, xxe_probe
from app.core.scanners import phpi, redirect, ssti


def obj(key: str, **prereqs) -> Objective:
    return Objective(id=key, title=key.title(), prereqs=Prereqs(**prereqs) if prereqs else Prereqs())


def test_the_dispatcher_drives_the_real_header_scanner(tmp_path: Path) -> None:
    # One target declares weak headers (a session cookie with no HttpOnly), the
    # other is buttoned up. The real detector decides each.
    targets = {
        'weak': {
            'url': 'http://shop.test/',
            'headers': {'Content-Type': 'text/html'},
            'set_cookies': ['sid=abc123; Path=/'],
        },
        'hardened': {
            'url': 'https://shop.test/',
            'headers': {
                'Content-Type': 'text/html',
                'Strict-Transport-Security': 'max-age=63072000',
                'Content-Security-Policy': "default-src 'self'; frame-ancestors 'none'",
                'X-Content-Type-Options': 'nosniff',
            },
            'set_cookies': ['sid=abc123; Path=/; Secure; HttpOnly; SameSite=Lax'],
        },
    }

    plan = Plan([obj('weak'), obj('hardened')])
    result = drive(plan, header_scan(targets, evidence_dir=tmp_path), max_active=2)

    assert set(result.dispatched) == {'weak', 'hardened'}
    assert result.progress.state == 'won'  # a proven finding wins the engagement

    by_id = {o.id: o for o in plan.objectives}
    # The weak target is a proven finding carrying the worst real severity.
    assert by_id['weak'].outcome.value == 'finding'
    assert by_id['weak'].severity == 'medium'  # cookie missing HttpOnly
    # The hardened target survives the same real detector.
    assert by_id['hardened'].outcome.value == 'no-finding'
    assert by_id['hardened'].severity is None

    # The evidence the loop recorded is a real file the real detector wrote.
    evidence = Path(by_id['weak'].evidence_path)
    assert evidence.exists()
    issues = json.loads(evidence.read_text(encoding='utf-8'))
    assert any(issue['key'].startswith('cookie:') and issue['severity'] == 'medium' for issue in issues)
    assert not (tmp_path / 'hardened.json').exists()  # nothing written for a clean target

    # The engagement's severity rolls up from the proven finding.
    assert result.progress.severity == 'medium'


def test_the_dispatcher_proves_idor_with_the_real_access_judge(tmp_path: Path) -> None:
    owner_order = b'{"order_id": 4021, "buyer_name": "Alice Brown", "buyer_email": "alice@example.com", "shipping_address": "14 Elm St", "total": 42.50}'
    json_headers = {'content-type': 'application/json'}

    cases = {
        # A second identity requests /orders/4021 and is served the owner's record.
        'bola': {
            'resource': 'GET /orders/4021',
            'owner': {'status': 200, 'headers': json_headers, 'body': owner_order},
            'other': {'status': 200, 'headers': json_headers, 'body': owner_order},
        },
        # A properly scoped endpoint: the second identity gets its own order.
        'scoped': {
            'resource': 'GET /orders/9988',
            'owner': {'status': 200, 'headers': json_headers, 'body': owner_order},
            'other': {'status': 200, 'headers': json_headers,
                      'body': b'{"order_id": 9988, "buyer_name": "Carol Diaz", "buyer_email": "carol@example.com", "shipping_address": "2 Oak Ave", "total": 7.00}'},
        },
    }

    plan = Plan([obj('bola'), obj('scoped')])
    result = drive(plan, access_probe(cases, evidence_dir=tmp_path), max_active=2)

    assert result.progress.state == 'won'
    by_id = {o.id: o for o in plan.objectives}

    # The cross-identity exposure is a proven high finding.
    assert by_id['bola'].outcome.value == 'finding'
    assert by_id['bola'].severity == 'high'
    verdict = json.loads(Path(by_id['bola'].evidence_path).read_text(encoding='utf-8'))
    assert verdict['verdict'] == 'same'  # the real judge decided the other identity got the owner's data

    # The scoped endpoint is clean under the same real judge.
    assert by_id['scoped'].outcome.value == 'no-finding'
    assert not (tmp_path / 'scoped.json').exists()


def test_the_dispatcher_drives_an_llm_agent_through_the_adapter() -> None:
    # a -> b: a proves a credential the agent carries into b. The "agent" here
    # is a stand-in loop; the point is the adapter hands it the brief and folds
    # its verdict back so the chain advances.
    plan = Plan([
        obj('recon'),
        obj('exploit', required_fact_ids=('creds',)),
    ])
    # the producer must declare the fact it hands forward
    plan.objectives[0].produces_fact_ids = ('creds',)

    seen = []

    def run(brief: AgentBrief):
        seen.append((brief.objective, dict(brief.won_state)))
        if brief.objective == 'recon':
            return StepResult(outcome=Outcome.FINDING, evidence_path='/workspace/recon.json', severity='medium',
                              facts=(('creds', '/workspace/creds.json'),))
        return StepResult(outcome=Outcome.FINDING, evidence_path='/workspace/exploit.json', severity='high')

    result = drive(plan, agent_executor(run), max_active=1)

    assert result.progress.state == 'won'
    assert [o.outcome.value for o in plan.objectives] == ['finding', 'finding']
    # The agent was briefed on each objective, and the won state carried the credential into b.
    assert seen[0][0] == 'recon'
    assert seen[1] == ('exploit', {'creds': '/workspace/creds.json'})


def test_an_agent_that_gets_nowhere_blocks_not_a_clean_no_finding() -> None:
    # An agent returning None could not make progress; that must block the
    # objective for replan or escalation, not read as a clean no-finding.
    plan = Plan([obj('a'), obj('b')])

    def run(brief: AgentBrief):
        return None  # the agent could not make progress

    result = drive(plan, agent_executor(run), max_active=2)

    assert set(result.dispatched) == {'a', 'b'}
    # Both are blocked, nothing proven, and the plan reads stuck rather than done.
    assert all(o.status.value == 'blocked' for o in plan.objectives)
    assert all(o.outcome is None for o in plan.objectives)
    assert all('agent' in (o.blocked_reason or '') for o in plan.objectives)
    assert result.progress.state == 'stuck'
    assert result.progress.blocked == 2


def test_an_agent_that_checked_and_found_nothing_is_a_clean_no_finding() -> None:
    # The other side of the contract: an explicit NO_FINDING is a real tested
    # result and completes cleanly, so "checked, clean" stays distinct from
    # "got nowhere".
    plan = Plan([obj('a')])

    def run(brief: AgentBrief):
        return StepResult(outcome=Outcome.NO_FINDING)

    result = drive(plan, agent_executor(run), max_active=1)

    assert result.progress.state == 'done'
    assert plan.objectives[0].status.value == 'completed'
    assert plan.objectives[0].outcome.value == 'no-finding'


@pytest.mark.asyncio
async def test_the_concurrent_dispatcher_drives_the_real_scanner_in_parallel(tmp_path: Path) -> None:
    # The concurrent path end to end with a REAL tool, not a stand-in: four weak
    # targets, the real header detector, run through drive_async + threaded so
    # the blocking scans overlap up to the ceiling and each proves a finding.
    targets = {
        f't{i}': {
            'url': 'http://shop.test/',
            'headers': {'Content-Type': 'text/html'},
            'set_cookies': [f'sid=v{i}; Path=/'],
        }
        for i in range(4)
    }

    plan = Plan([obj(key) for key in targets])
    result = await drive_async(plan, threaded(header_scan(targets, evidence_dir=tmp_path)), max_active=3)

    assert set(result.dispatched) == set(targets)
    assert result.progress.state == 'won'
    # Every objective is a real finding the detector decided, with a real evidence file.
    assert all(o.outcome.value == 'finding' and o.severity == 'medium' for o in plan.objectives)
    assert all((tmp_path / f'{key}.json').exists() for key in targets)
    issues = json.loads((tmp_path / 't0.json').read_text(encoding='utf-8'))
    assert any(issue['key'].startswith('cookie:') for issue in issues)


def test_the_dispatcher_confirms_error_based_sqli_with_the_real_oracle(tmp_path: Path) -> None:
    responses = {
        # A quote-closing probe drew a real MySQL error into the page.
        'login': {'url': 'https://shop.test/login',
                  'body': "<p>You have an error in your SQL syntax; check the manual near ''1</p>"},
        # A parameter that stayed well-behaved: no error surfaces.
        'search': {'url': 'https://shop.test/search', 'body': '<html><body>No results for your query.</body></html>'},
    }

    plan = Plan([obj('login'), obj('search')])
    result = drive(plan, sqli_error_probe(responses, evidence_dir=tmp_path), max_active=2)

    assert result.progress.state == 'won'
    by_id = {o.id: o for o in plan.objectives}
    # The database error is a proven high SQLi finding.
    assert by_id['login'].outcome.value == 'finding' and by_id['login'].severity == 'high'
    verdict = json.loads(Path(by_id['login'].evidence_path).read_text(encoding='utf-8'))
    assert verdict['engine'] == 'MySQL' and verdict['oracle'] == 'error-based'
    # The clean response is no finding, with nothing written.
    assert by_id['search'].outcome.value == 'no-finding'
    assert not (tmp_path / 'search.json').exists()


def test_the_dispatcher_confirms_error_based_nosqli_with_the_real_oracle(tmp_path: Path) -> None:
    # The same error-oracle binding, widened to NoSQL: a broken operator draws a
    # real MongoDB error, and the real nosqli oracle decides it.
    responses = {
        'filter': {'url': 'https://api.test/users',
                   'body': '{"error":"MongoError: unknown operator $gt in match stage"}'},
        'clean':  {'url': 'https://api.test/search', 'body': '{"results":[]}'},
    }

    plan = Plan([obj('filter'), obj('clean')])
    result = drive(plan, nosqli_error_probe(responses, evidence_dir=tmp_path), max_active=2)

    assert result.progress.state == 'won'
    by_id = {o.id: o for o in plan.objectives}
    assert by_id['filter'].outcome.value == 'finding' and by_id['filter'].severity == 'high'
    verdict = json.loads(Path(by_id['filter'].evidence_path).read_text(encoding='utf-8'))
    assert verdict['engine'] == 'MongoDB' and verdict['family'] == 'nosql' and verdict['oracle'] == 'error-based'
    assert by_id['clean'].outcome.value == 'no-finding'
    assert not (tmp_path / 'clean.json').exists()


def test_the_dispatcher_confirms_error_based_xpathi_with_the_real_oracle(tmp_path: Path) -> None:
    # And widened to XPath: a broken location step draws a real libxml XPath
    # error, decided by the real xpathi oracle through the shared binding.
    responses = {
        'lookup': {'url': 'https://app.test/find',
                   'body': "<b>Warning</b>: SimpleXMLElement::xpath(): Invalid predicate in /q"},
        'inert':  {'url': 'https://app.test/list', 'body': '<ul><li>item</li></ul>'},
    }

    plan = Plan([obj('lookup'), obj('inert')])
    result = drive(plan, xpathi_error_probe(responses, evidence_dir=tmp_path), max_active=2)

    assert result.progress.state == 'won'
    by_id = {o.id: o for o in plan.objectives}
    assert by_id['lookup'].outcome.value == 'finding' and by_id['lookup'].severity == 'high'
    verdict = json.loads(Path(by_id['lookup'].evidence_path).read_text(encoding='utf-8'))
    assert verdict['engine'] == 'libxml' and verdict['family'] == 'xpath' and verdict['oracle'] == 'error-based'
    assert by_id['inert'].outcome.value == 'no-finding'
    assert not (tmp_path / 'inert.json').exists()


def test_an_error_oracle_objective_with_no_response_is_blocked_not_clean(tmp_path: Path) -> None:
    # The MissingInput contract holds through the shared binding: an objective
    # with no captured response is a coverage gap, not tested-and-clean.
    responses = {'seen': {'url': 'https://api.test/x', 'body': '{"results":[]}'}}
    plan = Plan([obj('seen'), obj('unseen')])
    result = drive(plan, nosqli_error_probe(responses, evidence_dir=tmp_path), max_active=2)

    by_id = {o.id: o for o in plan.objectives}
    assert by_id['seen'].outcome.value == 'no-finding'
    assert by_id['unseen'].status.value == 'blocked'
    assert by_id['unseen'].outcome is None
    assert 'no response' in (by_id['unseen'].blocked_reason or '')
    assert result.progress.blocked == 1


def test_detector_probe_wires_the_real_ssti_oracle_through_the_dispatcher(tmp_path: Path) -> None:
    # The general seam carrying a REAL scanner verdict, not a stand-in: the SSTI
    # oracle decides whether a parameter reached a server-rendered template, and
    # detector_probe turns its verdict into dispatcher findings.
    captures = {
        # The template evaluated the expression: the product shows only in the
        # response, not the literal-text baseline -> confirmed SSTI (RCE).
        'inject': {'baseline': {'status_code': 200, 'body': '<p>rendered page</p>'},
                   'response': {'status_code': 200, 'body': f'<p>{ssti.PRODUCT}</p>'}},
        # The parameter is inert: the product never appears.
        'inert': {'baseline': {'status_code': 200, 'body': '<p>rendered page</p>'},
                  'response': {'status_code': 200, 'body': '<p>rendered page</p>'}},
    }

    def decide(objective, inputs):
        capture = captures.get(objective.id)
        if capture is None:
            return None
        product = ssti.verdict(capture['baseline'], capture['response'])
        if not product:
            return None
        return 'critical', {'oracle': 'ssti', 'product': product, 'url': objective.id}

    plan = Plan([obj('inject'), obj('inert')])
    result = drive(plan, detector_probe(decide, evidence_dir=tmp_path), max_active=2)

    assert result.progress.state == 'won'
    by_id = {o.id: o for o in plan.objectives}
    # The real oracle confirmed template injection: a critical finding with evidence.
    assert by_id['inject'].outcome.value == 'finding' and by_id['inject'].severity == 'critical'
    assert json.loads(Path(by_id['inject'].evidence_path).read_text(encoding='utf-8'))['product'] == ssti.PRODUCT
    # The inert parameter is a clean no-finding.
    assert by_id['inert'].outcome.value == 'no-finding'
    assert not (tmp_path / 'inert.json').exists()


def test_ssti_probe_confirms_template_injection_with_the_real_oracle(tmp_path: Path) -> None:
    # The baseline-diff binding carrying the REAL ssti oracle as a ready-made
    # executor: the product shows only in the probe response -> critical RCE.
    captures = {
        'inject': {'url': 'https://app.test/greet',
                   'baseline': {'status_code': 200, 'body': '<p>hello</p>'},
                   'response': {'status_code': 200, 'body': f'<p>{ssti.PRODUCT}</p>'}},
        'inert':  {'url': 'https://app.test/safe',
                   'baseline': {'status_code': 200, 'body': '<p>hello</p>'},
                   'response': {'status_code': 200, 'body': '<p>hello</p>'}},
    }

    plan = Plan([obj('inject'), obj('inert')])
    result = drive(plan, ssti_probe(captures, evidence_dir=tmp_path), max_active=2)

    assert result.progress.state == 'won'
    by_id = {o.id: o for o in plan.objectives}
    assert by_id['inject'].outcome.value == 'finding' and by_id['inject'].severity == 'critical'
    verdict = json.loads(Path(by_id['inject'].evidence_path).read_text(encoding='utf-8'))
    assert verdict['verdict'] == ssti.PRODUCT and verdict['family'] == 'ssti' and verdict['oracle'] == 'baseline-diff'
    assert by_id['inert'].outcome.value == 'no-finding'
    assert not (tmp_path / 'inert.json').exists()


def test_phpi_probe_confirms_php_injection_with_the_real_oracle(tmp_path: Path) -> None:
    # Same binding, PHP evaluation: the product shows only in the probe -> critical.
    captures = {
        'eval': {'url': 'https://app.test/calc',
                 'baseline': {'status_code': 200, 'body': 'result: none'},
                 'response': {'status_code': 200, 'body': f'result: {phpi.PRODUCT}'}},
    }

    plan = Plan([obj('eval')])
    result = drive(plan, phpi_probe(captures, evidence_dir=tmp_path), max_active=1)

    assert result.progress.state == 'won'
    o = plan.objectives[0]
    assert o.outcome.value == 'finding' and o.severity == 'critical'
    assert json.loads(Path(o.evidence_path).read_text(encoding='utf-8'))['family'] == 'php'


def test_traversal_probe_confirms_path_traversal_with_the_real_oracle(tmp_path: Path) -> None:
    # And arbitrary file read: a /etc/passwd signature in the probe, absent from
    # the baseline, is a real high finding the traversal oracle decides.
    captures = {
        'read': {'url': 'https://app.test/download?f=../../../../etc/passwd',
                 'baseline': {'status_code': 200, 'body': 'not found'},
                 'response': {'status_code': 200, 'body': 'root:x:0:0:root:/root:/bin/bash\n'}},
        'safe': {'url': 'https://app.test/download?f=report.pdf',
                 'baseline': {'status_code': 200, 'body': 'not found'},
                 'response': {'status_code': 200, 'body': '%PDF-1.4 ...'}},
    }

    plan = Plan([obj('read'), obj('safe')])
    result = drive(plan, traversal_probe(captures, evidence_dir=tmp_path), max_active=2)

    assert result.progress.state == 'won'
    by_id = {o.id: o for o in plan.objectives}
    assert by_id['read'].outcome.value == 'finding' and by_id['read'].severity == 'high'
    verdict = json.loads(Path(by_id['read'].evidence_path).read_text(encoding='utf-8'))
    assert verdict['verdict'] == 'unix' and verdict['family'] == 'traversal'
    assert by_id['safe'].outcome.value == 'no-finding'


def test_ssrf_probe_confirms_metadata_fetch_with_the_real_oracle(tmp_path: Path) -> None:
    # The baseline-diff binding carrying the real SSRF metadata oracle: the
    # probe answer discloses an IMDS listing absent from the baseline -> high.
    captures = {
        'fetch': {'url': 'https://app.test/preview?url=http://169.254.169.254/latest/meta-data/',
                  'baseline': {'status_code': 200, 'body': '<html>preview unavailable</html>'},
                  'response': {'status_code': 200, 'body': 'ami-id\ninstance-id\nlocal-ipv4'}},
        'benign': {'url': 'https://app.test/preview?url=https://example.com',
                   'baseline': {'status_code': 200, 'body': '<html>preview unavailable</html>'},
                   'response': {'status_code': 200, 'body': '<html>Example Domain</html>'}},
    }

    plan = Plan([obj('fetch'), obj('benign')])
    result = drive(plan, ssrf_probe(captures, evidence_dir=tmp_path), max_active=2)

    assert result.progress.state == 'won'
    by_id = {o.id: o for o in plan.objectives}
    assert by_id['fetch'].outcome.value == 'finding' and by_id['fetch'].severity == 'high'
    verdict = json.loads(Path(by_id['fetch'].evidence_path).read_text(encoding='utf-8'))
    assert verdict['family'] == 'ssrf' and verdict['oracle'] == 'baseline-diff' and verdict['verdict'] in ('ami-id', 'instance-id', 'local-ipv4')
    assert by_id['benign'].outcome.value == 'no-finding'


def test_xxe_probe_confirms_entity_expansion_with_the_real_oracle(tmp_path: Path) -> None:
    # The real XXE oracle: the declared entity's marker is expanded into the
    # probe response, absent from the baseline -> high finding.
    captures = {
        'import': {'url': 'https://app.test/import', 'marker': 'pxoob-7f3a2b',
                   'baseline': {'status_code': 200, 'body': '<ok/>'},
                   'response': {'status_code': 200, 'body': '<ok>pxoob-7f3a2b</ok>'}},
        'hardened': {'url': 'https://app.test/import2', 'marker': 'pxoob-9c1d',
                     'baseline': {'status_code': 200, 'body': '<ok/>'},
                     'response': {'status_code': 200, 'body': '<ok>&amp;ent;</ok>'}},
    }

    plan = Plan([obj('import'), obj('hardened')])
    result = drive(plan, xxe_probe(captures, evidence_dir=tmp_path), max_active=2)

    assert result.progress.state == 'won'
    by_id = {o.id: o for o in plan.objectives}
    assert by_id['import'].outcome.value == 'finding' and by_id['import'].severity == 'high'
    verdict = json.loads(Path(by_id['import'].evidence_path).read_text(encoding='utf-8'))
    assert verdict['marker'] == 'pxoob-7f3a2b' and verdict['family'] == 'xxe'
    assert by_id['hardened'].outcome.value == 'no-finding'


def test_cmdi_probe_confirms_command_injection_with_the_real_oracle(tmp_path: Path) -> None:
    # The real command-injection oracle: a shell evaluated the payload and the
    # collapsed marker echoes back -> critical RCE.
    captures = {
        'ping': {'url': 'https://app.test/ping', 'marker': 'CMDi8891',
                 'response': {'status_code': 200, 'body': 'PING output ... CMDi8891 ...'}},
        'safe': {'url': 'https://app.test/lookup', 'marker': 'CMDi4420',
                 'response': {'status_code': 200, 'body': 'no such host'}},
    }

    plan = Plan([obj('ping'), obj('safe')])
    result = drive(plan, cmdi_probe(captures, evidence_dir=tmp_path), max_active=2)

    assert result.progress.state == 'won'
    by_id = {o.id: o for o in plan.objectives}
    assert by_id['ping'].outcome.value == 'finding' and by_id['ping'].severity == 'critical'
    verdict = json.loads(Path(by_id['ping'].evidence_path).read_text(encoding='utf-8'))
    assert verdict['marker'] == 'CMDi8891' and verdict['family'] == 'command'
    assert by_id['safe'].outcome.value == 'no-finding'


def test_redirect_probe_confirms_open_redirect_with_the_real_oracle(tmp_path: Path) -> None:
    # The real open-redirect oracle: the canary value sends a 302 whose
    # resolved Location lands on the canary host -> medium finding.
    captures = {
        'go': {'base_url': 'https://app.test/go?next=x',
               'response': {'status_code': 302, 'url': 'https://app.test/go',
                            'headers': {'Location': f'https://{redirect.CANARY_HOST}/'}}},
        'scoped': {'base_url': 'https://app.test/go?next=y',
                   'response': {'status_code': 302, 'url': 'https://app.test/go',
                                'headers': {'Location': '/account'}}},
    }

    plan = Plan([obj('go'), obj('scoped')])
    result = drive(plan, redirect_probe(captures, evidence_dir=tmp_path), max_active=2)

    assert result.progress.state == 'won'
    by_id = {o.id: o for o in plan.objectives}
    assert by_id['go'].outcome.value == 'finding' and by_id['go'].severity == 'medium'
    verdict = json.loads(Path(by_id['go'].evidence_path).read_text(encoding='utf-8'))
    assert verdict['canary'] == redirect.CANARY_HOST and verdict['family'] == 'open-redirect'
    assert by_id['scoped'].outcome.value == 'no-finding'
    assert not (tmp_path / 'scoped.json').exists()


def test_sqli_probe_confirms_error_based_through_the_answers_oracle(tmp_path: Path) -> None:
    # The full SQLi oracle via the answers map: a quote-closing probe drew a
    # database error, a balanced one did not -> ('error', engine), high.
    captures = {
        'login': {'url': 'https://shop.test/login', 'value': '1',
                  'baseline': {'status_code': 200, 'body': 'Welcome'},
                  'answers': {
                      'break': {'status_code': 200, 'body': "You have an error in your SQL syntax; check the manual near ''1"},
                      'true':  {'status_code': 200, 'body': 'Welcome'},
                  }},
    }
    plan = Plan([obj('login')])
    result = drive(plan, sqli_probe(captures, evidence_dir=tmp_path), max_active=1)

    assert result.progress.state == 'won'
    o = plan.objectives[0]
    assert o.outcome.value == 'finding' and o.severity == 'high'
    verdict = json.loads(Path(o.evidence_path).read_text(encoding='utf-8'))
    assert verdict['technique'] == 'error' and verdict['detail'] == 'MySQL' and verdict['family'] == 'sql' and verdict['oracle'] == 'answers-diff'


def test_sqli_probe_confirms_blind_boolean_through_the_answers_oracle(tmp_path: Path) -> None:
    # The blind path with no error: the page comes back as the original on an
    # always-true condition and changes on always-false -> ('boolean', ...).
    page = 'Welcome back. Your dashboard shows 3 open orders and 2 saved addresses.'
    captures = {
        'id': {'url': 'https://shop.test/account', 'value': 'apple',
               'baseline': {'status_code': 200, 'body': page},
               'answers': {
                   'true':  {'status_code': 200, 'body': page},               # always-true: same as baseline
                   'false': {'status_code': 200, 'body': 'No account found.'},  # always-false: differs
               }},
    }
    plan = Plan([obj('id')])
    result = drive(plan, sqli_probe(captures, evidence_dir=tmp_path), max_active=1)

    assert result.progress.state == 'won'
    o = plan.objectives[0]
    assert o.outcome.value == 'finding' and o.severity == 'high'
    assert json.loads(Path(o.evidence_path).read_text(encoding='utf-8'))['technique'] == 'boolean'


def test_nosqli_and_xpathi_probes_confirm_through_their_answers_oracles(tmp_path: Path) -> None:
    # Smoke the other two bindings of the same seam via their deterministic
    # error branches.
    no_caps = {'filter': {'url': 'https://api.test/users', 'value': 'bob',
                          'baseline': {'status_code': 200, 'body': 'ok'},
                          'answers': {'error': {'status_code': 200, 'body': 'MongoError: bad operator $gt'}}}}
    xp_caps = {'find': {'url': 'https://app.test/find', 'value': 'bob',
                        'baseline': {'status_code': 200, 'body': 'ok'},
                        'answers': {'break': {'status_code': 200, 'body': 'SimpleXMLElement::xpath(): Invalid predicate'},
                                    'true':  {'status_code': 200, 'body': 'ok'}}}}

    r1 = drive(Plan([obj('filter')]), nosqli_probe(no_caps, evidence_dir=tmp_path), max_active=1)
    r2 = drive(Plan([obj('find')]), xpathi_probe(xp_caps, evidence_dir=tmp_path), max_active=1)

    assert r1.progress.state == 'won' and r2.progress.state == 'won'
    assert json.loads((tmp_path / 'filter.json').read_text(encoding='utf-8'))['family'] == 'nosql'
    assert json.loads((tmp_path / 'find.json').read_text(encoding='utf-8'))['family'] == 'xpath'


def test_an_answers_verdict_objective_with_no_capture_is_blocked_not_clean(tmp_path: Path) -> None:
    # The MissingInput contract holds through the answers-map binding too.
    caps = {'seen': {'url': 'https://api.test/x', 'value': 'v',
                     'baseline': {'status_code': 200, 'body': 'a'},
                     'answers': {'true': {'status_code': 200, 'body': 'a'}, 'false': {'status_code': 200, 'body': 'a'}}}}
    plan = Plan([obj('seen'), obj('unseen')])
    result = drive(plan, sqli_probe(caps, evidence_dir=tmp_path), max_active=2)

    by_id = {o.id: o for o in plan.objectives}
    assert by_id['seen'].outcome.value == 'no-finding'
    assert by_id['unseen'].status.value == 'blocked'
    assert 'no capture' in (by_id['unseen'].blocked_reason or '')
    assert result.progress.blocked == 1


def test_a_baseline_verdict_objective_with_no_capture_is_blocked_not_clean(tmp_path: Path) -> None:
    # The MissingInput contract holds through the baseline-diff binding too.
    captures = {'seen': {'url': 'https://app.test/x',
                         'baseline': {'status_code': 200, 'body': 'a'},
                         'response': {'status_code': 200, 'body': 'a'}}}
    plan = Plan([obj('seen'), obj('unseen')])
    result = drive(plan, ssti_probe(captures, evidence_dir=tmp_path), max_active=2)

    by_id = {o.id: o for o in plan.objectives}
    assert by_id['seen'].outcome.value == 'no-finding'
    assert by_id['unseen'].status.value == 'blocked'
    assert 'no capture' in (by_id['unseen'].blocked_reason or '')
    assert result.progress.blocked == 1


def test_a_baseline_verdict_with_a_missing_baseline_blocks_not_a_false_finding(tmp_path: Path) -> None:
    # The real danger of a baseline-diff: with no baseline the oracle compares
    # the marker-bearing probe against an empty body, so an always-present
    # marker would read as a confirmed critical. A missing or failed baseline
    # must block the objective as untested, never complete as a finding.
    captures = {
        # The probe carries the SSTI product, but there is no baseline to diff
        # against: this is a coverage gap, not a proven RCE.
        'nobaseline': {'url': 'https://app.test/greet',
                       'response': {'status_code': 200, 'body': f'<p>{ssti.PRODUCT}</p>'}},
        # The baseline request never landed (status 0): same gap, not a finding.
        'failed': {'url': 'https://app.test/greet2',
                   'baseline': {'status_code': 0, 'body': ''},
                   'response': {'status_code': 200, 'body': f'<p>{ssti.PRODUCT}</p>'}},
    }
    plan = Plan([obj('nobaseline'), obj('failed')])
    result = drive(plan, ssti_probe(captures, evidence_dir=tmp_path), max_active=2)

    by_id = {o.id: o for o in plan.objectives}
    for key in ('nobaseline', 'failed'):
        assert by_id[key].status.value == 'blocked'
        assert by_id[key].outcome is None  # emphatically not a critical finding
        assert 'missing or failed' in (by_id[key].blocked_reason or '')
    assert not (tmp_path / 'nobaseline.json').exists()
    assert result.progress.blocked == 2
    assert result.progress.state == 'stuck'


def test_an_xxe_probe_with_a_missing_baseline_blocks_not_a_false_finding(tmp_path: Path) -> None:
    # Same guard through the XXE binding: the expanded marker shows in the probe
    # but there is no baseline to prove it was absent before, so it blocks.
    captures = {
        'nobaseline': {'url': 'https://app.test/import', 'marker': 'pxoob-7f3a2b',
                       'response': {'status_code': 200, 'body': '<ok>pxoob-7f3a2b</ok>'}},
    }
    plan = Plan([obj('nobaseline')])
    result = drive(plan, xxe_probe(captures, evidence_dir=tmp_path), max_active=1)

    o = plan.objectives[0]
    assert o.status.value == 'blocked' and o.outcome is None
    assert 'missing or failed' in (o.blocked_reason or '')
    assert result.progress.blocked == 1


def test_an_answers_verdict_with_a_missing_baseline_blocks_not_a_false_finding(tmp_path: Path) -> None:
    # And through the answers-map binding: a database error in an answer with no
    # baseline (or no usable answer) is an untested gap, not a proven finding.
    captures = {
        'nobaseline': {'url': 'https://shop.test/login', 'value': '1',
                       'answers': {'break': {'status_code': 200,
                                             'body': "You have an error in your SQL syntax near ''1"}}},
        'noanswers': {'url': 'https://shop.test/search', 'value': '1',
                      'baseline': {'status_code': 200, 'body': 'ok'},
                      'answers': {'break': {'status_code': 0, 'body': ''}}},
    }
    plan = Plan([obj('nobaseline'), obj('noanswers')])
    result = drive(plan, sqli_probe(captures, evidence_dir=tmp_path), max_active=2)

    by_id = {o.id: o for o in plan.objectives}
    for key in ('nobaseline', 'noanswers'):
        assert by_id[key].status.value == 'blocked'
        assert by_id[key].outcome is None
        assert 'missing or failed' in (by_id[key].blocked_reason or '')
    assert result.progress.blocked == 2


def test_a_cmdi_probe_with_a_failed_response_blocks_not_a_clean_no_finding(tmp_path: Path) -> None:
    # A command-injection probe that never reached the target (status 0) carries
    # no body for the marker to echo in, so the oracle reads clean. That is an
    # untested gap, not a proven-safe result: block it rather than record a
    # no-finding for a probe that did not run.
    captures = {
        'failed': {'url': 'https://app.test/ping', 'marker': 'CMDi0001',
                   'response': {'status_code': 0, 'body': ''}},
        # A real 200 with no marker is a genuine clean result, not a gap.
        'clean':  {'url': 'https://app.test/lookup', 'marker': 'CMDi0002',
                   'response': {'status_code': 200, 'body': 'no such host'}},
    }
    plan = Plan([obj('failed'), obj('clean')])
    result = drive(plan, cmdi_probe(captures, evidence_dir=tmp_path), max_active=2)

    by_id = {o.id: o for o in plan.objectives}
    assert by_id['failed'].status.value == 'blocked'
    assert by_id['failed'].outcome is None
    assert 'missing or failed' in (by_id['failed'].blocked_reason or '')
    assert by_id['clean'].outcome.value == 'no-finding'
    assert result.progress.blocked == 1


def test_a_redirect_probe_with_a_failed_response_blocks_not_a_clean_no_finding(tmp_path: Path) -> None:
    # An open-redirect probe whose request never landed (status 0) cannot show a
    # redirect, so the oracle reads clean. A failed probe is an untested gap, not
    # a proven-safe result: block it. A real non-redirect (200) stays clean.
    captures = {
        'failed': {'base_url': 'https://app.test/go?next=x',
                   'response': {'status_code': 0, 'headers': {}, 'url': 'https://app.test/go'}},
        'clean':  {'base_url': 'https://app.test/go?next=y',
                   'response': {'status_code': 200, 'headers': {}, 'url': 'https://app.test/go'}},
    }
    plan = Plan([obj('failed'), obj('clean')])
    result = drive(plan, redirect_probe(captures, evidence_dir=tmp_path), max_active=2)

    by_id = {o.id: o for o in plan.objectives}
    assert by_id['failed'].status.value == 'blocked'
    assert by_id['failed'].outcome is None
    assert 'missing or failed' in (by_id['failed'].blocked_reason or '')
    assert by_id['clean'].outcome.value == 'no-finding'
    assert result.progress.blocked == 1


def test_an_objective_with_no_input_is_blocked_not_a_clean_no_finding(tmp_path: Path) -> None:
    # header_scan has a target for 'seen' but none for 'unseen'. The untested
    # objective must block as a coverage gap, not read as tested-and-clean.
    targets = {'seen': {'url': 'http://shop.test/', 'headers': {'Content-Type': 'text/html'},
                        'set_cookies': ['sid=a; Path=/']}}
    plan = Plan([obj('seen'), obj('unseen')])
    result = drive(plan, header_scan(targets, evidence_dir=tmp_path), max_active=2)

    by_id = {o.id: o for o in plan.objectives}
    assert by_id['seen'].outcome.value == 'finding'
    # The untested objective is blocked, not a silent clean no-finding.
    assert by_id['unseen'].status.value == 'blocked'
    assert by_id['unseen'].outcome is None
    assert 'no target' in (by_id['unseen'].blocked_reason or '')
    # A blocked objective keeps the plan from reading done, and its reason surfaces.
    assert result.progress.state == 'stuck'
    assert result.progress.blocked == 1
    assert any(b.objective == 'unseen' and 'no target' in b.reason for b in result.progress.blockers)


def test_an_answers_verdict_with_a_partly_failed_probe_set_counts_findings_but_blocks_a_clean(tmp_path: Path) -> None:
    # The half-answered gap: only part of the probe set came back. A finding
    # confirmed by the answers that DID arrive still counts (a real SQL error on
    # the break probe), even though another probe failed. But a *clean* reading
    # with any probe missing is not trustworthy — the always-true/always-false
    # comparison never fully ran — so it blocks as untested rather than passing
    # as a proven-safe no-finding.
    captures = {
        # break confirmed an error; the balanced 'true' probe never landed
        # (status 0). The error reading stands -> finding.
        'confirmed': {'url': 'https://shop.test/login', 'value': '1',
                      'baseline': {'status_code': 200, 'body': 'Welcome'},
                      'answers': {
                          'break': {'status_code': 200, 'body': "You have an error in your SQL syntax; check the manual near ''1"},
                          'true':  {'status_code': 0, 'body': ''},
                      }},
        # No error anywhere and the always-false probe failed (status 0), so the
        # oracle cannot confirm blind-boolean and returns None. Under the old
        # any()-guard this recorded a clean no-finding though half the set was
        # untested; now it must block.
        'half': {'url': 'https://shop.test/search', 'value': '1',
                 'baseline': {'status_code': 200, 'body': 'ok'},
                 'answers': {
                     'true':  {'status_code': 200, 'body': 'ok'},        # landed, matches baseline
                     'false': {'status_code': 0, 'body': ''},            # never landed
                 }},
    }
    plan = Plan([obj('confirmed'), obj('half')])
    result = drive(plan, sqli_probe(captures, evidence_dir=tmp_path), max_active=2)

    by_id = {o.id: o for o in plan.objectives}
    assert by_id['confirmed'].outcome.value == 'finding' and by_id['confirmed'].severity == 'high'
    assert json.loads(Path(by_id['confirmed'].evidence_path).read_text(encoding='utf-8'))['technique'] == 'error'
    assert by_id['half'].status.value == 'blocked'
    assert by_id['half'].outcome is None  # not a clean no-finding
    assert 'incomplete' in (by_id['half'].blocked_reason or '')
    assert result.progress.blocked == 1


OK = {'status_code': 200, 'body': 'ok'}

SQL_ERROR = {'status_code': 200, 'body': 'You have an error in your SQL syntax'}

OWNED = {'status': 200, 'body': '{"id": 7, "email": "alice@example.com"}'}


@pytest.mark.parametrize('probe, capture, reason', [
    (cmdi_probe,       {'response': OK},                                                             'no marker'),
    (cmdi_probe,       {'marker': 'm1', 'response': {'status': 200, 'body': 'm1'}},                  'missing or failed'),
    (xxe_probe,        {'baseline': OK, 'response': OK},                                             'no marker'),
    (sqli_error_probe, {'status_code': 0, 'body': ''},                                               'no response to read'),
    (sqli_error_probe, {'url': 'https://shop.test/'},                                                'no response to read'),
    (sqli_probe,       {'baseline': OK, 'answers': {'break': OK}},                                   'incomplete'),
    (sqli_probe,       {'baseline': OK, 'answers': {'true': OK, 'false': {**OK, 'blocked': True}}},  'incomplete'),
    (sqli_probe,       {'baseline': SQL_ERROR, 'answers': {'true': OK, 'false': OK}},                'already shows a backend error'),
    (header_scan,      {'url': 'https://shop.test/', 'status_code': 0, 'headers': {}},               'no response headers'),
    (access_probe,     {'owner': OWNED, 'other': {'status': 429}},                                   'rate_limited'),
    (access_probe,     {'owner': {'status': 500, 'body': 'oops'}, 'other': OWNED},                   'nothing to compare'),
])
def test_what_could_not_be_checked_is_blocked_never_decided(tmp_path: Path, probe, capture: dict, reason: str) -> None:
    plan = Plan([obj('a')])
    drive(plan, probe({'a': capture}, evidence_dir=tmp_path))

    assert plan.objectives[0].status.value == 'blocked' and plan.objectives[0].outcome is None
    assert reason in plan.objectives[0].blocked_reason
    assert list(tmp_path.iterdir()) == []


def test_evidence_stays_in_its_directory_whatever_the_objective_is_called(tmp_path: Path) -> None:
    root = tmp_path / 'evidence'
    ids = ['../escape', str(tmp_path / 'absolute'), 'sink:app/views.py:4', 'sink:app/views.py-4', 'Login', 'login', 'con', '..', 'შესვლა']
    plan = Plan([obj(key) for key in ids])

    drive(plan, detector_probe(lambda objective, inputs: ('high', {'id': objective.id}), evidence_dir=root), max_active=len(ids))

    paths = [Path(objective.evidence_path) for objective in plan.objectives]

    assert all(path.resolve().parent == root.resolve() for path in paths)
    assert len({path.name.lower() for path in paths}) == len(ids)
    assert [json.loads(path.read_text(encoding='utf-8'))['id'] for path in paths] == ids
    assert [path.name for path in tmp_path.iterdir()] == ['evidence']
