"""
Signature syntax: keys the engine does not support are refused with
where they are (and why, for keys known from other engines), every
built-in signature uses supported keys only, and a request block's
`redirects` and `max-redirects` are honoured by the scope-checking
client, overriding the scan's setting.
"""

import asyncio

from pathlib import Path

from app.core.scanners.signature_scanner import SignatureScanner
from app.core.scope import ScopePolicy
from app.core.signatures.compiler import compile_signature
from app.engines.http import ScopedHTTPClient
from tests.intruder_support import target_server


TEMPLATES = Path(__file__).resolve().parents[1] / 'templates'

SIGNATURE = """
id: probe
name: Probe
severity: info
requests:
  - method: GET
    path:
      - "{{BaseURL}}/redirect?to=/landing"
    {extra}
    matchers:
      - type: word
        part: body
        words:
          - "/landing"
"""


def test_response_body_prefers_utf8_when_no_charset_is_declared() -> None:
    from app.core.scanners.http_client import decode_body

    utf8 = 'cut here …'.encode('utf-8')

    assert decode_body(utf8, 'text/html') == 'cut here …'
    assert decode_body(utf8, None) == 'cut here …'
    assert decode_body('café'.encode('latin-1'), 'text/html; charset=iso-8859-1') == 'café'
    assert decode_body(b'\xe9', 'text/plain') == 'é'


def test_unsupported_keys_are_refused_with_where_and_why() -> None:
    compiled = compile_signature("""
id: other-engine
name: Other engine
severity: low
http:
  - method: GET
requests:
  - method: GET
    path: ["/"]
    threads: 50
    matchers:
      - type: word
        words: [x]
        encoding: hex
""")

    assert not compiled.is_valid
    assert any('top level: `http` is not supported (request blocks go under `requests`)' in error for error in compiled.errors)
    assert any('request 1: `threads` is not supported' in error for error in compiled.errors)
    assert any('request 1, matcher 1: `encoding` is not supported' in error for error in compiled.errors)


def own_templates() -> list:
    """
    Phantom's own signatures; the community ones are checked when they
    are converted (`scripts/convert_templates.py`).
    """

    return [path for path in TEMPLATES.rglob('*.yaml') if 'community' not in path.parts]


def test_every_built_in_signature_uses_supported_keys() -> None:
    invalid = {path.name: compile_signature(path.read_text(encoding='utf-8')).errors for path in own_templates()}

    assert {name: errors for name, errors in invalid.items() if errors} == {}


def test_every_built_in_signature_maps_to_a_weakness() -> None:
    """
    Every shipped signature carries a CWE, so its findings cross-reference
    the OWASP and PCI categories instead of landing unclassified.
    """

    from app.core.findings.standards import standards_of
    from app.core.signatures.parser import SignatureParser

    missing = []
    unmapped = []

    for path in own_templates():
        cwe = (SignatureParser.parse_yaml(path.read_text(encoding='utf-8')).get('metadata') or {}).get('cwe_id')

        if not cwe:
            missing.append(path.name)
        elif not standards_of(cwe) and cwe != 'CWE-1336':
            unmapped.append((path.name, cwe))

    assert missing == [], f'signatures without a CWE: {missing}'
    assert unmapped == [], f'CWEs with no OWASP category: {unmapped}'


def run(extra: str, follow_scan: bool) -> dict:
    definition = compile_signature(SIGNATURE.replace('{extra}', extra)).definition

    async def scan() -> dict:
        with target_server() as target:
            client = ScopedHTTPClient(ScopePolicy.from_rules({'in': ['127.0.0.1']}), follow_redirects=follow_scan, timeout=5)
            scanner = SignatureScanner(http_client=client)

            try:
                return await scanner.scan_with_signature(definition, f'http://127.0.0.1:{target.port}')

            finally:
                await scanner.close()
                await client.close()

    return asyncio.run(scan())


def test_a_request_block_decides_whether_redirects_are_followed() -> None:
    assert run('redirects: true', follow_scan=False)['matched'] is True
    assert run('redirects: false', follow_scan=True)['matched'] is False
    assert run('redirects: true\n    max-redirects: 0', follow_scan=False)['matched'] is False
