"""
`scripts.convert_templates`: Jaeles signatures and the Nuclei templates
the importer leaves out become signatures that ask and match the same
in Phantom's own scanner.
"""

import asyncio

from pathlib import Path
from typing import Any, Dict, List, Tuple

import pytest

from fastapi.testclient import TestClient
from sqlalchemy.ext.asyncio import async_sessionmaker

from app.config import Settings
from app.core.scanners.signature_scanner import SignatureScanner
from app.core.signatures.nuclei import Converted, Refused
from app.core.signatures.parser import SignatureParser
from app.database import build_engine
from app.main import create_app
from scripts.convert_templates import convert_file, unique
from scripts.convertlib.jaeles import convert_jaeles
from scripts.convertlib.library import place
from scripts.convertlib.nuclei import convert_nuclei
from tests.conftest import _create_schema


HERE = Path('lab/one.yaml')

INFO = 'info: {name: Lab, author: a, severity: high}'


class Site:
    """
    Answers by the path asked for; a path of None gives no answer.
    """

    def __init__(self, pages: Dict[str, Any], default: Tuple[int, str] = (404, 'no')):
        self.pages = pages
        self.default = default
        self.asked: List[Dict[str, Any]] = []

    async def request(self, **request: Any) -> Dict[str, Any]:
        self.asked.append(request)
        page = self.pages.get(request['url'].removeprefix('http://lab.test'), self.default)

        if page is None:
            return {'error': 'timeout', 'status_code': 0, 'headers': {}, 'body': ''}

        status, body, *headers = page

        return {'status_code': status, 'headers': headers[0] if headers else {'content-type': 'text/html'}, 'body': body, 'elapsed': 0.1}


def scan(converted: Converted, site: Site) -> bool:
    scanner = SignatureScanner(http_client=site)

    return asyncio.run(scanner.scan_with_signature(converted.definition, 'http://lab.test'))['matched']


def jaeles(text: str) -> Converted:
    return convert_jaeles(text, HERE)[0]


def nuclei(text: str, source: Path = HERE) -> Converted:
    return convert_nuclei(text, source)[0]


CHAIN = f"""
id: chain
{INFO}
flow: http(1) && http(2)
http:
  - path: ["{{{{BaseURL}}}}/", "{{{{BaseURL}}}}/readme.txt"]
    matchers:
      - {{type: word, words: ["Plugin One"], internal: true}}
  - path: ["{{{{BaseURL}}}}/hole"]
    matchers:
      - {{type: word, words: ["leak"]}}
      - {{type: status, status: [500]}}
"""


@pytest.mark.parametrize('pages, matched', [
    ({'/': (200, 'Plugin One'), '/hole': (200, 'leak')}, True),
    ({'/readme.txt': (200, 'Plugin One'), '/hole': (500, 'x')}, True),
    ({'/hole': (200, 'leak')}, False),
    ({'/': (200, 'Plugin One')}, False),
    ({'/': None, '/readme.txt': None, '/hole': (200, 'leak')}, False),
])
def test_a_chain_matches_only_when_every_step_did(pages: Dict[str, Any], matched: bool) -> None:
    assert scan(nuclei(CHAIN), Site(pages)) is matched


def test_numbers_inside_a_later_step_follow_the_steps_before_it() -> None:
    converted = nuclei(f"""
id: compare
{INFO}
flow: http(1) && http(2)
http:
  - path: ["{{{{BaseURL}}}}/"]
    matchers: [{{type: status, status: [200], internal: true}}]
  - raw:
      - "GET /a HTTP/1.1\\nHost: {{{{Hostname}}}}\\n\\n"
      - "GET /b HTTP/1.1\\nHost: {{{{Hostname}}}}\\n\\n"
    matchers:
      - {{type: dsl, dsl: ['contains(body_1, "first") && status_code_2 != 404']}}
""")

    assert scan(converted, Site({'/': (200, 'x'), '/a': (200, 'first'), '/b': (200, 'x')}))
    assert not scan(converted, Site({'/': (200, 'first'), '/a': (200, 'x'), '/b': (200, 'x')}))
    assert not scan(converted, Site({'/': (200, 'x'), '/a': (200, 'first')}))


def test_a_flow_with_code_or_a_browser_is_refused() -> None:
    for flow in ('"http(1); http(2)"', '"if (http(1)) { http(2) }"', '"http(1) && headless(1)"'):
        with pytest.raises(Refused):
            nuclei(CHAIN.replace('http(1) && http(2)', flow))


def test_payload_files_are_read_and_stay_inside_the_folder(tmp_path: Path) -> None:
    (tmp_path / 'helpers').mkdir()
    (tmp_path / 'helpers' / 'list.txt').write_text('/one\n\n/two\n')
    text = f"""
id: files
{INFO}
http:
  - path: ["{{{{BaseURL}}}}{{{{path}}}}"]
    payloads: {{path: helpers/list.txt}}
    matchers: [{{type: status, status: [200]}}]
"""
    source = tmp_path / 'http' / 'one.yaml'
    site = Site({'/two': (200, 'x')})

    assert scan(nuclei(text, source), site)
    assert sorted(item['url'] for item in site.asked) == ['http://lab.test/one', 'http://lab.test/two']

    with pytest.raises(Refused):
        nuclei(text.replace('helpers/list.txt', '../../../secret.txt'), source)


def test_jaeles_lists_prefixes_and_detections() -> None:
    converted = jaeles("""
id: Lab Panel CVE-2020-1234
info: {name: Panel, risk: High}
params:
  - root: '{{.BaseURL}}'
replicate: {ports: '8080', prefixes: 'app'}
variables:
  - end: |
      /one
      /two
requests:
  - method: GET
    redirect: false
    url: >-
      {{.root}}{{.end}}?x=1
    headers:
      - Referer: '{{.BaseURL}}'
    detections:
      - >-
        StatusCode() == 200 && StringSearch("resHeaders", "Content-Type: text") && RegexSearch("body", "a\\.b<\\/title>")
references:
  - link: https://example.test/a
""")
    site = Site({'/app/two?x=1': (200, 'a.b</title>')})

    assert scan(converted, site)
    assert len(site.asked) == 4 == converted.requests
    assert site.asked[0]['headers'] == {'Referer': 'http://lab.test'}
    assert not scan(converted, Site({'/one?x=1': (200, 'aXb</title>')}))
    assert converted.definition['severity'] == 'high'
    assert converted.definition['metadata']['cve_id'] == 'CVE-2020-1234'
    assert '8080' in converted.definition['metadata']['limitations']


ORIGIN = """
id: bypass
info: {name: Bypass, risk: Medium}
origin: {method: GET, url: '{{.BaseURL}}/admin'}
requests:
  - method: GET
    url: '{{.BaseURL}}/admin/.'
    detections:
      - StatusCode() == 200 && StatusCode() != OriginStatusCode() && Math.abs(ContentLength() - OriginContentLength()) > 5
"""


@pytest.mark.parametrize('origin, matched', [((403, 'no'), True), ((200, 'no'), False), ((403, 'long answer'), False), (None, False)])
def test_jaeles_compares_with_the_origin(origin: Any, matched: bool) -> None:
    assert scan(jaeles(ORIGIN), Site({'/admin': origin, '/admin/.': (200, 'long answer')})) is matched


def test_a_fuzz_signature_starts_off_and_looks_for_its_own_payload() -> None:
    converted = jaeles("""
id: cors
type: fuzz
info: {name: Cors, risk: Medium}
payloads: ['http://a.test', 'http://b.test']
requests:
  - generators:
      - Header("{{.payload}}", "Origin")
    detections:
      - >-
        StringSearch("resHeaders", "Access-Control-Allow-Origin: {{.payload}}")
""")

    assert converted.quiet
    assert scan(converted, Site({'/': (200, 'x', {'access-control-allow-origin': 'http://b.test'})}))
    assert not scan(converted, Site({'/': (200, 'x', {'access-control-allow-origin': '*'})}))


def test_nothing_is_sent_to_the_listeners_of_the_authors() -> None:
    converted = jaeles("""
id: ssrf
info: {name: Ssrf, risk: High}
params:
  - dest: abc.burpcollaborator.net
requests:
  - method: GET
    url: '{{.BaseURL}}/?u=http://{{.dest}}'
    detections:
      - StatusCode() == 200 && RegexSearch("body", "(?m)<html><body>[a-z0-9]+</body></html>")
""")

    assert 'burpcollaborator' not in converted.template
    assert 'http://{{interactsh-url}}' in converted.template


@pytest.mark.parametrize('detection', [
    'StatusCode() < 300 && StatusCode() >= 500',
    'HasPopUp()',
    'StatusCode() == 200 && StringSearch("body", "a"b")',
])
def test_what_jaeles_says_and_phantom_cannot_is_refused(detection: str) -> None:
    with pytest.raises(Refused):
        jaeles(f"""
id: no
info: {{name: No, risk: Low}}
requests:
  - method: GET
    url: '{{{{.BaseURL}}}}/'
    detections:
      - >-
        {detection}
""")


def test_two_files_with_one_id_both_stay(tmp_path: Path) -> None:
    for name in ('a', 'b'):
        (tmp_path / f'{name}.yaml').write_text(ORIGIN.replace('/admin', f'/{name}'))

    kept, refused = unique([convert_file(str(tmp_path), f'{name}.yaml') for name in ('a', 'b')])

    assert list(kept) == ['jaeles-bypass', 'jaeles-bypass-b'] and not refused
    assert all(SignatureParser.load(made.template)['id'] == identifier for identifier, (_name, made) in kept.items())


@pytest.mark.parametrize('name, identifier, info, expected', [
    ('nuclei-templates/http/cves/2021/CVE-2021-1.yaml', 'CVE-2021-1', '', 'cves/2021/CVE-2021-1.yaml'),
    ('nuclei-templates/http/exposures/tokens/a.yaml', 'a', '', 'exposure/tokens/a.yaml'),
    ('jaeles-signatures/cves/a.yaml', 'jaeles-a', '  cve-id: CVE-2020-12345', 'cves/2020/jaeles-a.yaml'),
    ('jaeles-signatures/fuzz/lfi/a.yaml', 'jaeles-a.yaml', '', 'fuzzing/jaeles-a.yaml'),
    ('jaeles-signatures/common/a.yaml', 'jaeles-odoo-lfi', '', 'vulnerabilities/other/jaeles-odoo-lfi.yaml'),
    ('jaeles-signatures/common/a.yaml', 'jaeles-docker', '', 'misconfiguration/jaeles-docker.yaml'),
])
def test_signatures_are_sorted_by_topic(name: str, identifier: str, info: str, expected: str) -> None:
    assert place(name, identifier, f'info:\n{info}\n') == expected


def test_community_signatures_start_off_and_keep_the_choice(settings: Settings, tmp_path: Path) -> None:
    folder = tmp_path / 'templates'
    path = folder / 'community' / 'cves' / '2020' / 'one.yaml'
    path.parent.mkdir(parents=True)
    path.write_text(jaeles(ORIGIN).template)
    (folder / 'exposure').mkdir()
    (folder / 'exposure' / 'own.yaml').write_text(jaeles(ORIGIN.replace('bypass', 'own')).template)
    settings.TEMPLATES_DIR = folder
    asyncio.run(_create_schema(settings.DATABASE_URL))

    def start(change: bool = False) -> Dict[str, Any]:
        with TestClient(create_app(settings, async_sessionmaker(build_engine(settings.DATABASE_URL), expire_on_commit=False))) as client:
            rows = {row['signature_id']: row for row in client.get('/api/v1/signatures').json()}

            if change:
                assert client.patch(f'/api/v1/signatures/{rows["jaeles-bypass"]["id"]}', json={'is_active': True}).status_code == 200

            return rows

    first = start(change=True)
    assert {name: (row['is_active'], row['category']) for name, row in first.items()} == {'jaeles-bypass': (False, 'cves'), 'jaeles-own': (True, 'exposure')}

    path.write_text(path.read_text().replace('name: Bypass', 'name: Changed'))
    second = start()
    assert second['jaeles-bypass']['is_active'] and second['jaeles-bypass']['name'] == 'Changed'

    path.unlink()
    assert list(start()) == ['jaeles-own']
