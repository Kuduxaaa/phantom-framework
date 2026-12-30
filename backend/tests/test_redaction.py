"""
Redaction service tests: the vectors shared with the interface, body and
record redaction, and the policy decisions.

The vectors in `fixtures/redaction_cases.json` are also run by the
frontend suite against `src/utils/secrets.ts`; the frontend copy must be
identical so both sides are held to the same expectations.
"""

import base64
import copy
import json
import time

from pathlib import Path
from typing import Any, Dict

import pytest

from app.core.exceptions import PermissionDeniedError
from app.core.redaction import (
    export_decision,
    find_secrets,
    is_sensitive_header,
    is_sensitive_name,
    mask_value,
    mcp_reveals,
    placeholder,
    prepare_body_export,
    redact_body,
    redact_bytes,
    redact_data,
    redact_finding,
    redact_flow,
    redact_headers,
    redact_intercept_item,
    redact_scan,
    redact_text,
)
from app.core.redaction.inline import inline_spans


FIXTURES = Path(__file__).parent / 'fixtures'

FRONTEND_CASES = Path(__file__).resolve().parents[2] / 'frontend' / 'src' / 'utils' / '__tests__' / 'redaction_cases.json'

CASES: Dict[str, Any] = json.loads((FIXTURES / 'redaction_cases.json').read_text(encoding='utf-8'))

JWT = 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c'


@pytest.mark.parametrize('case', CASES['text'], ids=[case['name'] for case in CASES['text']])
def test_shared_text_vectors(case: Dict[str, Any]) -> None:
    """
    Text is masked exactly as the interface masks it, with the same kinds.
    """

    assert redact_text(case['input']) == case['output']
    assert [span.kind for span in find_secrets(case['input'])] == case['kinds']


@pytest.mark.parametrize('piece', [
    'token:/',
    'token:1',
    'cookie:a=',
    'cookie:',
    'Cookie: a=b; ',
    'Authorization: ',
    'Bearer ',
    'Authorization: Digest a=",',
    'x-',
    'token:' + ' ' * 50,
])
def test_headers_inside_a_line_are_found_in_linear_time(piece: str) -> None:
    """
    A long hostile line takes time in proportion to its length.
    """

    started = time.perf_counter()

    inline_spans(piece * (200_000 // len(piece)))

    assert time.perf_counter() - started < 3


def test_shared_value_and_name_vectors() -> None:
    """
    Header values, header names and field names follow the shared vectors.
    """

    for case in CASES['value']:
        assert mask_value(case['input']) == case['output'], case

    for case in CASES['header_names']:
        assert is_sensitive_header(case['name']) is case['sensitive'], case

    for case in CASES['names']:
        assert is_sensitive_name(case['name']) is case['sensitive'], case


def test_frontend_copy_of_the_vectors_is_identical() -> None:
    """
    The interface runs the very same vectors.
    """

    assert FRONTEND_CASES.read_text(encoding='utf-8') == (FIXTURES / 'redaction_cases.json').read_text(encoding='utf-8')


def test_placeholder_names_kind_and_length() -> None:
    """
    The placeholder counts UTF-16 units and groups thousands like the UI.
    """

    assert placeholder('abc', 'cookie') == '•••••••• (cookie, 3 chars)'
    assert placeholder('x' * 1234) == '•••••••• (secret, 1,234 chars)'
    assert placeholder('😀') == '•••••••• (secret, 2 chars)'


def test_header_pairs_keep_names_scheme_and_cookie_names() -> None:
    """
    Header pairs are masked like header lines; ordinary headers stay.
    """

    pairs = [
        ('Authorization', 'Bearer abc123'),
        ('Cookie', 'sid=s3cr3t; theme=dark'),
        ('Referer', 'https://a.test/?api_key=zzz'),
        ('Accept', 'text/html'),
    ]

    masked = dict(redact_headers(pairs))

    assert masked['Authorization'] == 'Bearer •••••••• (Bearer, 6 chars)'
    assert masked['Cookie'].startswith('sid=') and 'theme=' in masked['Cookie'] and 's3cr3t' not in masked['Cookie']
    assert 'zzz' not in masked['Referer']
    assert masked['Accept'] == 'text/html'


def test_json_bodies_are_redacted_field_by_field() -> None:
    """
    Sensitive keys are masked whatever the value type, nested values under
    them too, reflected header lists like headers, and other strings by
    token format; the layout follows the original.
    """

    document = {
        'user':     'alice',
        'otp':      123456,
        'auth':     {'kind': 'bearer', 'value': 'v'},
        'note':     f'see {JWT}',
        'headers':  [['Authorization', 'Basic dXNlcjpwYXNz'], ['Accept', '*/*']],
        'Cookie':   'sid=1',
        'enabled':  True,
        'author':   'kept',
    }

    compact = json.loads(redact_body(json.dumps(document, separators=(',', ':')), 'application/json'))

    assert compact['user'] == 'alice'
    assert compact['otp'] == '•••••••• (field, 6 chars)'
    assert compact['auth'] == {'kind': '•••••••• (field, 6 chars)', 'value': '•••••••• (field, 1 chars)'}
    assert JWT not in compact['note']
    assert compact['headers'] == [['Authorization', 'Basic •••••••• (Basic, 12 chars)'], ['Accept', '*/*']]
    assert compact['Cookie'] == '•••••••• (field, 5 chars)'
    assert compact['enabled'] is True and compact['author'] == 'kept'

    assert '\n' in redact_body(json.dumps(document, indent=4), 'application/json')
    assert redact_body('{"a": 1}', 'application/json') == '{"a": 1}'
    assert 'p4ss' not in redact_body('{"password": "p4ss", broken', 'application/json')


def test_form_text_and_binary_bodies() -> None:
    """
    Form and text bodies are scanned as text; non-UTF-8 bytes are scanned
    in place and the surrounding bytes are kept.
    """

    assert 'hunter2' not in redact_body('user=a&password=hunter2', 'application/x-www-form-urlencoded')
    assert redact_body('plain text', 'text/plain') == 'plain text'

    binary = b'\x89PNG\x00\xff AKIAIOSFODNN7EXAMPLE \x01\x02'
    redacted = redact_bytes(binary, 'image/png')

    assert b'AKIAIOSFODNN7EXAMPLE' not in redacted
    assert redacted.startswith(b'\x89PNG\x00\xff ') and redacted.endswith(b' \x01\x02')
    assert redact_bytes(b'\xff\xfe\x00no secrets') == b'\xff\xfe\x00no secrets'


def flow_record() -> Dict[str, Any]:
    """
    A flow detail record carrying credentials in every field.
    """

    body = json.dumps({'password': 'hunter2', 'ok': True})

    return {
        'id':               1,
        'path':             '/login',
        'query':            'access_token=qtok&x=1',
        'url':              'https://a.test/login?access_token=qtok&x=1',
        'error':            None,
        'request_headers':  [['Authorization', f'Bearer {JWT}'], ['Host', 'a.test']],
        'response_headers': [['Set-Cookie', 'session=abc; Path=/']],
        'request_body':     {'encoding': 'utf-8', 'content': body, 'size': len(body), 'truncated': False, 'mime': 'application/json'},
        'response_body':    {
            'encoding':  'base64',
            'content':   base64.b64encode(b'\xff\x00' + JWT.encode()).decode(),
            'size':      2 + len(JWT),
            'truncated': False,
            'mime':      'application/octet-stream',
        },
    }


def test_flow_records_are_redacted_without_touching_the_input() -> None:
    """
    Every captured field of a flow is redacted into a new record.
    """

    original = flow_record()
    snapshot = copy.deepcopy(original)
    redacted = redact_flow(original)
    text = json.dumps(redacted)

    assert original == snapshot

    for secret in ('qtok', JWT, 'hunter2', 'session=abc'):
        assert secret not in text

    assert b'\xff\x00' in base64.b64decode(redacted['response_body']['content'])
    assert JWT.encode() not in base64.b64decode(redacted['response_body']['content'])
    assert redacted['request_headers'][1] == ['Host', 'a.test']
    assert redacted['response_headers'][0][1].endswith('Path=/')


def test_intercept_items_findings_and_scans() -> None:
    """
    Held messages (including the editable raw body), finding evidence and
    PoC, and scan headers and logs are redacted.
    """

    item = {
        'url':      'http://a.test/?token=abc',
        'headers':  [['Cookie', 'sid=s1']],
        'body':     {'encoding': 'utf-8', 'content': 'password=p1', 'size': 11, 'truncated': False, 'mime': 'application/x-www-form-urlencoded'},
        'raw_body': {'encoding': 'utf-8', 'content': 'password=p1', 'size': 11},
    }

    held = json.dumps(redact_intercept_item(item))

    assert 'abc' not in held and 'sid=s1' not in held and 'p1' not in held

    finding = {
        'poc':          f'curl -H "Authorization: Bearer {JWT}" https://a.test',
        'affected_url': 'https://a.test/?api_key=k-123',
        'description':  None,
        'remediation':  None,
        'evidence':     {'matches': [{'url': 'https://a.test/?sid=777', 'extracted': ['AKIAIOSFODNN7EXAMPLE']}]},
    }

    findings = json.dumps(redact_finding(finding))

    for secret in (JWT, 'k-123', '777', 'AKIAIOSFODNN7EXAMPLE'):
        assert secret not in findings

    scan = {
        'config':        {'http': {'headers': {'Authorization': 'Bearer abc123', 'X-Trace': 'keep'}}},
        'progress':      {'url': 'https://a.test/?token=t-9'},
        'error_message': None,
        'log':           [{'ts': 1.0, 'level': 'info', 'text': 'GET /?password=pw-1'}],
    }

    scans = redact_scan(scan)

    assert scans['config']['http']['headers'] == {'Authorization': 'Bearer •••••••• (Bearer, 6 chars)', 'X-Trace': '•••••••• (header, 4 chars)'}
    assert 't-9' not in json.dumps(scans) and 'pw-1' not in json.dumps(scans)
    assert redact_data({'nested': [{'client_secret': 42}]}) == {'nested': [{'client_secret': '•••••••• (field, 2 chars)'}]}


def test_the_place_in_the_code_of_a_finding_stays_readable() -> None:
    """
    `code` names a one-time code everywhere else, so only a finding's
    evidence is exempt, and there only the fields that name a place.
    """

    code = {
        'place':  'src/app.py:10',
        'file':   'src/app.py',
        'line':   10,
        'commit': 'a1b2c3d4' * 5,
        'route':  {'method': 'GET', 'path': '/orders/{id}'},
        'routes': [{'method': 'GET', 'path': '/search'}, {'method': 'POST', 'path': '/search'}],
    }

    assert redact_finding({'evidence': {'code': code}})['evidence'] == {'code': code}


def test_anything_else_under_code_stays_masked() -> None:
    evidence = {
        'code':     {
            'file':   f'src/{JWT}.py',
            'line':   '123456',
            'value':  '654321',
            'otp':    {'file': 'one-time-7'},
            'route':  {'method': 'GET', 'path': f'/reset/{JWT}', 'pin': 4321},
            'routes': 'open-sesame',
        },
        'response': {'code': {'file': 'login-55', 'value': 'code-66'}},
    }

    shown = redact_finding({'evidence': evidence})['evidence']
    text = json.dumps(shown)

    for secret in (JWT, '123456', '654321', 'one-time-7', '4321', 'open-sesame', 'login-55', 'code-66'):
        assert secret not in text

    assert shown['code']['file'].startswith('src/') and shown['code']['route']['method'] == 'GET'
    assert evidence['code']['value'] == '654321'

    for plain in ('731904', 731904):
        assert '731904' not in json.dumps(redact_finding({'evidence': {'code': plain}}))
        assert '731904' not in json.dumps(redact_data({'code': plain}))

    scan = redact_scan({'result_summary': {'code': {'file': 'scan-77'}}, 'progress': None, 'config': None})

    assert 'scan-77' not in json.dumps(scan)


def test_mcp_policy_decision() -> None:
    """
    The MCP policy redacts by default and refuses reveal unless allowed.
    """

    assert mcp_reveals('redact', False, None) is False
    assert mcp_reveals('redact', False, False) is False
    assert mcp_reveals('redact', True, True) is True
    assert mcp_reveals('reveal', False, None) is True

    with pytest.raises(PermissionDeniedError) as denied:
        mcp_reveals('redact', False, True)

    assert denied.value.code == 'permission_denied'


def test_export_policy_decision_and_body_export() -> None:
    """
    The export policy redacts, reveals or asks; coded raw bytes are served
    decoded when they must be redacted.
    """

    assert export_decision('redact') == 'redact'
    assert export_decision('reveal') == 'reveal'
    assert export_decision('reveal', False) == 'redact'
    assert export_decision('ask') == 'ask'
    assert export_decision('ask', True) == 'reveal'
    assert export_decision('ask', False) == 'redact'

    with pytest.raises(PermissionDeniedError):
        export_decision('redact', True)

    plain = b'{"token":"abc"}'

    assert prepare_body_export(b'gzipped', plain, 'application/json', 'ask').data is None
    assert prepare_body_export(b'gzipped', plain, 'application/json', 'reveal').data == b'gzipped'

    redacted = prepare_body_export(b'gzipped', plain, 'application/json', 'redact')

    assert redacted.decoded is True
    assert b'abc' not in redacted.data
    assert prepare_body_export(plain, plain, 'application/json', 'redact').decoded is False


def test_the_cross_origin_policy_is_no_secret() -> None:
    policy = 'Access-Control-Allow-Origin: https://evil.example\nAccess-Control-Allow-Credentials: true'

    assert redact_text(policy) == policy
    assert is_sensitive_header('X-Credentials')


def test_json_duplicate_keys_do_not_restore_the_source_text() -> None:
    body = r'{"user":"reader","nested":{"p\u0061ssword":{"parts":["previous-value"]},"password":""}}'
    masked = redact_body(body, 'application/json')

    assert json.loads(masked) == {'user': 'reader', 'nested': {'password': ''}}
    assert 'previous-value' not in masked


def test_utf8_bom_does_not_skip_structured_redaction() -> None:
    body = r'{"user":"reader","p\u0061ssword":{"parts":["sample-value"]}}'.encode('utf-8-sig')
    masked = redact_bytes(body)

    assert masked.startswith(b'\xef\xbb\xbf')
    assert b'sample-value' not in masked
    assert json.loads(masked)['user'] == 'reader'


def test_masked_json_preserves_escaped_surrogates() -> None:
    body = rb'{"note":"\ud800","password":"sample-value"}'
    masked = redact_bytes(body, 'application/json')

    assert b'sample-value' not in masked
    assert json.loads(masked)['note'] == '\ud800'
