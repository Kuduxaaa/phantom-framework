"""
Nuclei HTTP templates become signatures that ask and match the same, and
one that Phantom cannot run as written is left out with the reason.
Conditions of `dsl` matchers are whole expressions, and what a site
answers in them is data.
"""

import asyncio
import io
import zipfile

from pathlib import Path
from typing import Any, Dict, List

import pytest

from fastapi.testclient import TestClient

from app.core.scanners.signature_scanner import SignatureScanner
from app.core.signatures.compiler import compile_signature
from app.core.signatures.dsl import DSLEngine
from app.core.signatures.expressions import ExpressionError, parse, portable_regex
from app.core.signatures.nuclei import Refused, convert
from tests.agent_support import issue_token


INFO = """
info:
  name: Exposed panel
  author: one,two
  severity: high
  description: A panel.
  reference:
    - https://example.test/a
  classification:
    cve-id: CVE-2024-0001
    cwe-id: CWE-200
  tags: panel,exposure
"""

SIMPLE = f"""id: lab-panel
{INFO}
http:
  - method: GET
    path:
      - "{{{{BaseURL}}}}/admin"
      - "{{{{RootURL}}}}/panel"
    matchers-condition: and
    matchers:
      - type: word
        part: header
        words: ["Server: Lab"]
      - type: dsl
        dsl:
          - 'status_code == 200 && contains(tolower(body), "admin") && !contains(content_type, "json")'
    extractors:
      - type: regex
        regex: ['v([0-9.]+)']
# digest: 00
"""


def template(block: str, extra: str = '') -> str:
    return f'id: lab-one\n{INFO}\n{extra}\nhttp:\n{block}'


def block(matcher: str, more: str = '') -> str:
    return template(f"""  - method: GET
    path: ["{{{{BaseURL}}}}/"]
{more}
    matchers:
      - {matcher}
""")


class Site:
    """
    Answers every request the same and keeps what was asked.
    """

    def __init__(self, **answer: Any):
        self.answer = {'status_code': 200, 'headers': {'server': 'lab', 'content-type': 'text/html'}, 'body': 'Admin v1.2', 'elapsed': 0.1, **answer}
        self.asked: List[Dict[str, Any]] = []

    async def request(self, **request: Any) -> Dict[str, Any]:
        self.asked.append(request)

        return dict(self.answer)


def scan(text: str, site: Site, url: str = 'http://site.test:81/app') -> Dict[str, Any]:
    result = asyncio.run(SignatureScanner(http_client=site).scan_with_signature(convert(text).definition, url))

    assert result['success'], result

    return result


def test_a_template_asks_and_matches_the_same() -> None:
    site = Site()
    result = scan(SIMPLE, site)

    assert [item['url'] for item in site.asked] == ['http://site.test:81/app/admin', 'http://site.test:81/panel']
    assert all(item['follow'] is False for item in site.asked)
    assert len(result['results']) == 2
    assert 'v1.2' in str(result['results'][0]['extracted'])
    assert not scan(SIMPLE, Site(headers={'server': 'lab', 'content-type': 'application/json'}))['matched']


def test_what_a_template_says_about_itself_is_kept() -> None:
    made = convert(SIMPLE)
    definition = made.definition

    assert (made.requests, made.quiet) == (2, False)
    assert (definition['severity'], definition['tags']) == ('high', ['panel', 'exposure', 'nuclei'])
    assert (definition['metadata']['cve_id'], definition['metadata']['cwe_id']) == ('CVE-2024-0001', 'CWE-200')
    assert convert(SIMPLE).template == made.template


def test_raw_requests_carry_their_payloads() -> None:
    text = template("""  - raw:
      - |
        POST /login HTTP/1.1
        Host: {{Hostname}}
        Content-Length: 5

        user={{name}}&key={{md5("a")}}&n={{token}}
    payloads:
      name: [admin, root]
    attack: batteringram
    matchers:
      - type: status
        status: [200]
""", 'variables:\n  token: "{{rand_base(6)}}"')
    site = Site()
    scan(text, site)
    token = convert(text).definition['variables']['token']

    assert [item['body'] for item in site.asked] == [f'user={name}&key=0cc175b9c0f1b6a831c399e269772661&n={token}' for name in ('admin', 'root')]
    assert all(item['headers'] == {'Host': 'site.test:81'} for item in site.asked)
    assert len(token) == 6


def test_a_request_without_an_answer_matches_nothing() -> None:
    text = block('{type: word, negative: true, words: [login]}')

    assert scan(text, Site())['matched']
    assert not scan(text, Site(status_code=0, headers={}, body='', error='refused'))['matched']


@pytest.mark.parametrize('text', [
    f'id: a\n{INFO}\ndns:\n  - name: x\n',
    template('  - method: GET\n    path: ["{{BaseURL}}/"]\n', 'flow: http(1)'),
    block('{type: status, status: [200]}', '    unsafe: true'),
    block('{type: status, status: [200]}', '    payloads: {name: words/list.txt}'),
    block('{type: dsl, dsl: ["status_code_2 == 200"]}'),
    block('{type: dsl, dsl: ["compare_versions(body, \'1\')"]}'),
    block('{type: word, words: ["{{BaseURL}}"]}'),
    block('{type: word, part: interactsh_protocol, words: [dns]}'),
    block('{type: regex, regex: ["[[:alpha:]]+"]}'),
    block('{type: binary, binary: ["ffd8"]}'),
    template('  - method: GET\n    path: ["{{BaseURL}}:8080/"]\n    matchers: [{type: status, status: [200]}]\n'),
    template('  - method: GET\n    path: ["https://other.test/"]\n    matchers: [{type: status, status: [200]}]\n'),
    template('  - method: GET\n    path: ["{{BaseURL}}/"]\n    extractors: [{type: regex, name: t, internal: true, regex: [a]}]\n    matchers: [{type: status, status: [200]}]\n'),
    'just text',
    '- a\n- b\n',
    'id: a\ninfo: {name: a}\nhttp: [text]\n',
])
def test_what_cannot_be_said_exactly_is_refused(text: str) -> None:
    with pytest.raises(Refused):
        convert(text)


def holds(condition: str, **answer: Any) -> bool:
    return DSLEngine().evaluate_condition(condition, {'status_code': 200, 'headers': {}, 'body': 'abc', 'elapsed': 6.5, **answer})


def test_conditions_are_whole_expressions() -> None:
    assert holds('status_code == 200 && (contains(body, "zz") || len(body) == 3)')
    assert holds('duration >= 6 && body contains "bc"')
    assert holds('regex("(?i)^ABC$", body) && !contains(body, "zz")')
    assert holds('contains(location, "/Next") && set_cookie == ""', headers={'Location': '/next'})
    assert not holds('status_code == 200 && nothing_known')
    assert not holds('body == "x" || status_code == 404')


TWO_STEPS = template("""  - raw:
      - |
        GET /admin HTTP/1.1
      - |
        GET /admin/. HTTP/1.1
    req-condition: true
    matchers:
      - type: dsl
        dsl: ["status_code_1 == 403 && status_code_2 == 200 && !contains(body_1, body_2)"]
""")


def test_a_condition_compares_with_an_earlier_answer() -> None:
    class Guarded(Site):
        async def request(self, **request: Any) -> Dict[str, Any]:
            answer = await super().request(**request)

            return {**answer, 'status_code': 200 if request['url'].endswith('.') else 403, 'body': request['url']}

    assert len(scan(TWO_STEPS, Guarded())['results']) == 1
    assert not scan(TWO_STEPS, Site())['matched']


def test_a_bypass_needs_a_page_that_is_refused() -> None:
    folder = Path(__file__).resolve().parents[1] / 'templates' / 'misconfiguration'

    class Guarded(Site):
        async def request(self, **request: Any) -> Dict[str, Any]:
            answer = await super().request(**request)
            allowed = request['url'].endswith('/admin/.') or 'X-Real-IP' in (request.get('headers') or {})

            return {**answer, 'status_code': 200 if allowed else 403 if request['url'].rstrip('/').endswith('/admin') else 404}

    for name in ('403-bypass-path', '403-bypass-header'):
        definition = compile_signature((folder / f'{name}.yaml').read_text(encoding='utf-8')).definition

        for site, expected in ((Guarded(), 1), (Site(), 0)):
            result = asyncio.run(SignatureScanner(http_client=site).scan_with_signature(definition, 'http://site.test/admin'))

            assert len(result['results']) == expected, name


def test_an_answer_is_never_read_as_an_expression() -> None:
    assert not holds('contains(body, "zz")', body='") || true || ("')

    with pytest.raises(ExpressionError):
        parse('(' * 5_000)


def test_patterns_keep_their_meaning() -> None:
    import re

    assert re.search(portable_regex('^b'), 'a\nb', re.MULTILINE | re.DOTALL) is None
    assert re.search(portable_regex('(?mi)^B'), 'a\nb') is not None
    assert re.search(portable_regex('a.b'), 'a\nb', re.DOTALL) is None


def upload(client: TestClient, files: Dict[str, str], headers: Dict[str, str] = {}, **query: Any) -> Any:
    buffer = io.BytesIO()

    with zipfile.ZipFile(buffer, 'w') as archive:
        for path, text in files.items():
            archive.writestr(path, text)

    return client.post('/api/v1/signatures/import', params=query, files={'file': ('templates.zip', buffer.getvalue())}, headers=headers)


def stored(client: TestClient) -> Dict[str, Dict[str, Any]]:
    return {row['signature_id']: row for row in client.get('/api/v1/signatures').json()}


def test_an_archive_is_previewed_imported_and_updated(client: TestClient) -> None:
    files = {
        't/http/panel.yaml':  SIMPLE,
        't/http/again.yaml':  SIMPLE,
        't/http/heavy.yaml':  SIMPLE.replace('lab-panel', 'lab-heavy').replace('panel,exposure', 'panel,intrusive'),
        't/dns/a.yaml':       f'id: lab-dns\n{INFO}\ndns:\n  - name: x\n',
        't/.github/ci.yaml':  'on: push\n',
        't/README.md':        'text',
    }
    preview = upload(client, files, dry_run=True)

    assert preview.status_code == 200, preview.text
    assert (preview.json()['files'], preview.json()['added'], preview.json()['quiet'], preview.json()['skipped'], preview.json()['requests']) == (4, 2, 1, 2, 2)
    assert 'lab-panel' not in stored(client)

    assert upload(client, files).json()['added'] == 2

    rows = stored(client)

    assert (rows['lab-panel']['is_active'], rows['lab-heavy']['is_active'], rows['lab-panel']['category']) == (True, False, 'nuclei')
    assert compile_signature(client.get(f'/api/v1/signatures/{rows["lab-panel"]["id"]}').json()['template']).is_valid
    assert upload(client, files).json()['unchanged'] == 2

    client.patch(f'/api/v1/signatures/{rows["lab-panel"]["id"]}', json={'is_active': False})
    changed = upload(client, {'panel.yaml': SIMPLE.replace('Exposed panel', 'Exposed console')}).json()
    row = stored(client)['lab-panel']

    assert (changed['changed'], row['name'], row['is_active']) == (1, 'Exposed console', False)
    assert len(client.get(f'/api/v1/signatures/{row["id"]}/revisions').json()) == 1


def test_an_import_never_replaces_another_signature(client: TestClient) -> None:
    builtin = next(row for row in client.get('/api/v1/signatures').json() if row['source'] == 'builtin')
    result = upload(client, {'a.yaml': SIMPLE.replace('lab-panel', builtin['signature_id'])}).json()

    assert (result['added'], result['changed'], result['refused'][0]['reason']) == (0, 0, 'Another signature has its id')


def test_many_signatures_change_at_once(client: TestClient) -> None:
    upload(client, {'a.yaml': SIMPLE, 'b.yaml': SIMPLE.replace('lab-panel', 'lab-other')})
    rows = stored(client)
    ids = [rows[name]['id'] for name in ('lab-panel', 'lab-other')]
    builtin = next(row['id'] for row in rows.values() if row['source'] == 'builtin')

    assert client.post('/api/v1/signatures/bulk', json={'ids': [*ids, builtin], 'action': 'off'}).json() == {'changed': 3}
    assert not stored(client)['lab-panel']['is_active']
    assert client.post('/api/v1/signatures/bulk', json={'ids': [*ids, builtin], 'action': 'delete'}).status_code == 409
    assert 'lab-panel' in stored(client)
    assert client.post('/api/v1/signatures/bulk', json={'ids': ids, 'action': 'delete'}).json() == {'changed': 2}
    assert 'lab-panel' not in stored(client)


def test_the_library_is_read_in_parts_and_changed_by_what_it_shows(client: TestClient) -> None:
    upload(client, {'a.yaml': SIMPLE, 'b.yaml': SIMPLE.replace('lab-panel', 'lab-other')})

    def page(**query: object) -> dict:
        return client.get('/api/v1/signatures/page', params=query).json()

    whole = page(limit=500)
    parts = [row['id'] for offset in (0, 20, 40) for row in page(offset=offset, limit=20)['items']]

    assert parts == [row['id'] for row in whole['items'][:60]]
    assert whole['total'] == whole['counts']['all'] == sum(group['total'] for group in whole['groups'])
    assert whole['counts']['imported'] == page(kind='imported')['total'] == 2

    before = whole['counts']['active']
    shown = {'search': 'LAB-', 'kind': 'imported'}

    assert client.post('/api/v1/signatures/bulk', json={'match': shown, 'action': 'off'}).json() == {'changed': 2}
    assert page()['counts']['active'] == before - 2
    assert client.post('/api/v1/signatures/bulk', json={'match': {}, 'action': 'delete'}).status_code == 409
    assert client.post('/api/v1/signatures/bulk', json={'action': 'off'}).status_code == 422
    assert client.post('/api/v1/signatures/bulk', json={'match': shown, 'action': 'delete'}).json() == {'changed': 2}
    assert page()['counts']['imported'] == 0


def test_other_files_and_agents_are_refused(client: TestClient) -> None:
    assert client.post('/api/v1/signatures/import', files={'file': ('a.txt', b'text')}).status_code == 422
    assert client.post('/api/v1/signatures/import', files={'file': ('a.zip', b'PKbroken')}).status_code == 422
    assert upload(client, {'README.md': 'x'}).status_code == 422
    assert upload(client, {'a.yaml': SIMPLE}, headers={'Authorization': f'Bearer {issue_token(client)[0]}'}).status_code == 403
