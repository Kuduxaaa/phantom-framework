"""
Scan findings keep what the signature says about itself: `info.confidence`
becomes the finding's confidence (an unknown value is ignored) and
`info.limitations` travels in the evidence, so a scanner result is never
shown as more certain than its signature claims.
"""

from pathlib import Path

from app.core.findings.weakness import weakness_of
from app.core.signatures.compiler import compile_signature
from app.engines.signature import SignatureEngine


SIGNATURE = """
id: timing-probe
name: Timing probe
severity: medium
info:
  confidence: tentative
  limitations: Response timing is noisy on shared hosts; confirm by hand.
requests:
  - method: GET
    path: ["{{BaseURL}}/"]
    matchers:
      - type: status
        status: [200]
"""


def test_confidence_and_limitations_reach_the_finding() -> None:
    compiled = compile_signature(SIGNATURE)

    assert compiled.is_valid, compiled.errors

    report = SignatureEngine._finding({'pk': 3, 'definition': compiled.definition}, [{'url': 'http://127.0.0.1/?a=1', 'method': 'GET', 'status_code': 200}])

    assert report.confidence == 'tentative'
    assert report.evidence['limitations'] == 'Response timing is noisy on shared hosts; confirm by hand.'
    assert report.affected_url == 'http://127.0.0.1/'


def test_built_in_signatures_describe_the_weakness_not_the_check() -> None:
    compiled = compile_signature(SIGNATURE.replace('confidence: tentative', 'cwe-id: CWE-89'))
    match = {'url': "http://shop.test/api/products?page=2&sort=a'b", 'payload': "a'b", 'method': 'GET', 'status_code': 500}
    own = SignatureEngine._finding({'pk': 3, 'definition': compiled.definition}, [match])
    builtin = SignatureEngine._finding({'pk': 3, 'builtin': True, 'definition': compiled.definition}, [match])

    assert own.title == 'Timing probe' and 'parameterised' in own.remediation
    assert builtin.title == 'SQL injection: GET /api/products' and builtin.affected_parameter == 'sort'
    assert 'SQL statement' in builtin.description and builtin.evidence['signature'] == 'Timing probe'


def test_every_built_in_signature_has_words_for_its_finding() -> None:
    for path in (Path(__file__).parent.parent / 'templates').rglob('*.yaml'):
        if 'community' in path.parts:
            continue

        definition = compile_signature(path.read_text(encoding='utf-8')).definition

        assert weakness_of(definition['metadata']['cwe_id']), path.name
