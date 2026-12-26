"""
Detection benchmark against the deterministic scan lab: every built-in
signature runs against the hardened lab and matches nothing (no false
positives), the known weaknesses of the vulnerable lab are found (no
false negatives for them), the request count stays bounded, and the
engine's matcher and extractor kinds keep their behaviour.
"""

import asyncio
import copy

from pathlib import Path
from typing import Any, Dict, List

from app.core.scanners.injection import expand_json_injection
from app.core.scanners.signature_scanner import SignatureScanner
from app.core.scope import ScopePolicy
from app.core.signatures.compiler import compile_signature
from app.engines.http import ScopedHTTPClient
from tests.scan_lab import scan_lab


TEMPLATES = Path(__file__).resolve().parents[1] / 'templates'

EXPECTED_ON_VULNERABLE = {'xss-reflected', 'xss-reflected-executable', 'xss-polyglot', 'sqli-error-based', 'ssrf-detection', 'fuzz-param-ssrf', 'cors-reflected-origin', 'exposed-git-config', 'exposed-dotenv', 'directory-listing', 'exposed-phpinfo', 'exposed-openapi-spec', 'exposed-spring-actuator', 'exposed-private-key', 'exposed-sql-dump', 'exposed-apache-server-status', 'exposed-aws-credentials', 'exposed-npmrc-token', 'exposed-htpasswd', 'exposed-web-config'}

MAX_REQUESTS = 2_000


def builtins() -> List[Dict[str, Any]]:
    return [compile_signature(path.read_text(encoding='utf-8')).definition for path in sorted(TEMPLATES.rglob('*.yaml')) if 'community' not in path.parts]


def run_all(base: str, definitions: List[Dict[str, Any]]) -> Dict[str, bool]:
    async def go() -> Dict[str, bool]:
        client = ScopedHTTPClient(ScopePolicy.from_rules({'in': ['127.0.0.1']}), timeout=5)
        scanner = SignatureScanner(http_client=client)
        found: Dict[str, bool] = {}

        try:
            for definition in definitions:
                if definition.get('id') == 'sqli-time-based':
                    continue

                result = await scanner.scan_with_signature(definition, base)
                found[definition['id']] = bool(result.get('matched'))
        finally:
            await scanner.close()
            await client.close()

        return found

    return asyncio.run(go())


def test_builtins_find_nothing_on_the_hardened_lab() -> None:
    with scan_lab('hardened') as lab:
        found = run_all(lab.url, builtins())

    assert [name for name, matched in found.items() if matched] == []
    assert len(lab.requests) <= MAX_REQUESTS


def test_builtins_find_the_known_weaknesses_of_the_vulnerable_lab() -> None:
    with scan_lab('vulnerable') as lab:
        found = run_all(lab.url, [item for item in builtins() if item['id'] in EXPECTED_ON_VULNERABLE])

    assert {name for name, matched in found.items() if matched} == EXPECTED_ON_VULNERABLE


def scan_definition(base: str, definition: Dict[str, Any]) -> Dict[str, Any]:
    async def go() -> Dict[str, Any]:
        client = ScopedHTTPClient(ScopePolicy.from_rules({'in': ['127.0.0.1']}), timeout=5)
        scanner = SignatureScanner(http_client=client)

        try:
            return await scanner.scan_with_signature(definition, base)
        finally:
            await scanner.close()
            await client.close()

    return asyncio.run(go())


def json_body_sqli(point: Dict[str, Any]) -> Dict[str, Any]:
    """
    The error-based SQLi signature with only its JSON body-injection
    requests kept, so a match can come only from the body, not from a
    query parameter the lab also answers.
    """

    sqli = expand_json_injection(copy.deepcopy(next(item for item in builtins() if item['id'] == 'sqli-error-based')), [point])
    sqli['requests'] = [request for request in sqli['requests'] if request.get('method') == 'POST']

    return sqli


def test_json_body_injection_finds_a_quote_reflected_into_a_database_error() -> None:
    point = {'method': 'POST', 'path': '/api/search', 'body': {'q': 'shoes', 'page': 1}}

    with scan_lab('vulnerable') as lab:
        hit = scan_definition(lab.url, json_body_sqli(point))

    with scan_lab('hardened') as lab:
        miss = scan_definition(lab.url, json_body_sqli(point))

    assert hit.get('matched') is True
    assert any(result.get('method') == 'POST' and '/api/search' in str(result.get('url')) for result in hit.get('results', []))
    assert miss.get('matched') is False


def test_json_injection_leaves_a_signature_untouched_without_any_points() -> None:
    sqli = next(item for item in builtins() if item['id'] == 'sqli-error-based')
    before = copy.deepcopy(sqli)

    expand_json_injection(sqli, [])

    assert sqli == before


def scan_one(base: str, template: str) -> Dict[str, Any]:
    async def go() -> Dict[str, Any]:
        client = ScopedHTTPClient(ScopePolicy.from_rules({'in': ['127.0.0.1']}), timeout=5)
        scanner = SignatureScanner(http_client=client)

        try:
            return await scanner.scan_with_signature(compile_signature(template).definition, base)
        finally:
            await scanner.close()
            await client.close()

    return asyncio.run(go())


ENGINE = """
id: engine-kinds
name: Engine kinds
severity: info
requests:
  - method: GET
    path:
      - "{{BaseURL}}/api/user"
    matchers-condition: and
    matchers:
      - type: status
        status: [200]
      - type: word
        part: body
        words: ["token", "lab"]
        condition: and
      - type: regex
        part: body
        regex: ['"id":\\s*7']
      - type: word
        part: body
        words: ["Adminer"]
        negative: true
      - type: dsl
        dsl:
          - "status_code == 200"
          - "body contains 'user'"
          - "content_length > 10"
        condition: and
    extractors:
      - type: json
        name: token
        json: ["user.token"]
      - type: regex
        name: id
        regex: ['"id":\\s*(\\d+)']
        group: 1
      - type: kval
        name: powered
        kval: [x-powered-by]
"""


def test_matcher_and_extractor_kinds_keep_their_behaviour() -> None:
    with scan_lab('vulnerable') as lab:
        hit = scan_one(lab.url, ENGINE)

    with scan_lab('hardened') as lab:
        miss = scan_one(lab.url, ENGINE)

    assert hit['matched'] is True and miss['matched'] is False

    extracted = hit['results'][0]['extracted']

    assert extracted.get('token') == ['lab-session-token-0123456789']
    assert extracted.get('id') == ['7']
    assert extracted.get('powered') == ['PHP/5.4.1']


def test_a_reflected_finding_carries_the_response_bytes() -> None:
    reflected = (TEMPLATES / 'injection' / 'xss' / 'reflected.yaml').read_text(encoding='utf-8')

    with scan_lab('vulnerable') as lab:
        hit = scan_one(lab.url, reflected)

    assert hit['matched'] is True

    reflections = [match.get('reflection') for match in hit['results']]

    assert any(reflections), 'a reflected XSS match should capture an excerpt of the response proving the reflection'


SEVERAL = """
id: own-proof
name: Own proof
severity: medium
requests:
  - method: GET
    path: ['/search?q={{payload}}']
    attack: batteringram
    payloads:
      payload: ['<alpha1>', '<bravo2>', '<delta3>']
    matchers:
      - type: status
        status: [200]
"""


def test_each_match_of_a_batch_carries_its_own_proof() -> None:
    """
    A batch is matched after all of it was sent; every match shows the
    payload its own request carried, not the last one.
    """

    with scan_lab('vulnerable') as lab:
        hit = scan_one(lab.url, SEVERAL)

    assert len(hit['results']) == 3
    assert all(match['payload'] in match['reflection'] for match in hit['results'])


def test_a_header_finding_carries_the_header_and_what_asked_for_it() -> None:
    """
    A weakness shown by headers alone names the answer's headers as proof,
    and the request's own, without which it cannot be repeated.
    """

    cors = (TEMPLATES / 'misconfiguration' / 'cors-reflected-origin.yaml').read_text(encoding='utf-8')

    with scan_lab('vulnerable') as lab:
        match = scan_one(lab.url, cors)['results'][0]

    proof = match['reflection'].lower().splitlines()

    assert proof == ['access-control-allow-origin: https://evil.example', 'access-control-allow-credentials: true']
    assert match['headers'] == {'Origin': 'https://evil.example'}
