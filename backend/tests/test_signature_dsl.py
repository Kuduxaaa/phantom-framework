"""
Values a scanned site sends back are data in a signature's expressions:
what a signature's author writes is evaluated, what a site answers is
inserted as it is, whether on its own or as a function's argument.
"""

import asyncio
import base64

from typing import Any, Dict, List

from app.core.scanners.signature_scanner import SignatureScanner
from app.core.signatures.compiler import compile_signature
from app.core.signatures.dsl import MAX_GENERATED, DSLEngine


HOSTILE = '{{repeat(a,50)}}{{other}}{{BaseURL}}'

CHAINED = """
id: chained
name: Chained
severity: info
requests:
  - method: GET
    path: ["/first"]
    matchers:
      - type: status
        status: [200]
    extractors:
      - type: regex
        name: token
        internal: true
        group: 1
        regex: ['token=(.*);']
  - method: GET
    path: ["/second"]
    headers:
      X-Token: "{{token}}"
    matchers:
      - type: status
        status: [200]
"""


def engine() -> DSLEngine:
    dsl = DSLEngine({'base_url': 'http://site.test'})
    dsl.set_variable('token', HOSTILE, received=True)
    dsl.set_variable('other', 'authored')

    return dsl


def test_a_received_value_is_never_evaluated() -> None:
    assert engine().evaluate('/x?t={{token}}&o={{other}}') == f'/x?t={HOSTILE}&o=authored'


def test_a_received_value_can_be_a_function_argument() -> None:
    dsl = engine()

    assert dsl.evaluate('{{base64({{token}})}}') == base64.b64encode(HOSTILE.encode()).decode()

    dsl.set_variable('token', 'a,b")}}{{len(x', received=True)

    assert dsl.evaluate('{{to_upper({{token}})}}') == 'A,B")}}{{LEN(X'


def test_authored_values_are_still_evaluated() -> None:
    dsl = engine()
    dsl.set_variable('payload', '{{to_upper({{other}})}}-{{BaseURL}}')
    dsl.set_variable('token', '{{len(abcd)}}')

    assert dsl.evaluate('{{to_upper(abc)}}') == 'ABC'
    assert dsl.evaluate('{{token}}') == '4'

    fresh = DSLEngine({'base_url': 'http://site.test'})
    fresh.set_variable('payload', '{{to_upper({{other}})}}-{{BaseURL}}')
    fresh.set_variable('other', 'x')

    assert fresh.evaluate('{{payload}}') == 'X-http://site.test'


def test_a_function_generates_a_bounded_amount() -> None:
    dsl = DSLEngine()

    for call in (f'{{{{repeat(ab,{MAX_GENERATED})}}}}', f'{{{{rand_text_alpha({MAX_GENERATED + 1})}}}}'):
        assert dsl.evaluate(call) == call


class Site:
    """
    An HTTP client answering every request with a hostile token.
    """

    def __init__(self) -> None:
        self.sent: List[Dict[str, Any]] = []

    async def request(self, method: str, url: str, headers: Dict[str, str] = None, **_rest: Any) -> Dict[str, Any]:
        self.sent.append({'url': url, 'headers': dict(headers or {})})

        return {'url': url, 'status_code': 200, 'headers': {}, 'body': f'token={HOSTILE};', 'raw': '', 'elapsed': 0.0}


def test_a_scan_sends_an_extracted_value_back_as_it_was() -> None:
    compiled = compile_signature(CHAINED)

    assert compiled.is_valid, compiled.errors

    site = Site()
    asyncio.run(SignatureScanner(site).scan_with_signature(compiled.definition, 'http://site.test'))

    assert [item['url'] for item in site.sent] == ['http://site.test/first', 'http://site.test/second']
    assert site.sent[1]['headers']['X-Token'] == HOSTILE
