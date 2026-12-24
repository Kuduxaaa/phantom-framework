"""
Match and replace: the rule engine on its own, and the rules rewriting
real traffic through the running proxy, with intercept on and off.
"""

import json

from concurrent.futures import ThreadPoolExecutor
from typing import List

import httpx
import pytest

from fastapi.testclient import TestClient

from app.config import Settings
from app.core.proxy.intercept import RequestMessage, ResponseMessage
from app.core.proxy.rewrite import ReplaceRule, RewriteSet, RuleError
from app.runtime.rewrite import parse_rewrites
from tests.test_proxy_intercept import (  # noqa: F401
    EchoServer,
    browse,
    echo,
    header,
    held,
    latest_flow,
    pool,
    start,
    tls_echo,
    trust,
)


RULES = '/api/v1/proxy/match-replace'


def rule(target: str, part: str, match: str, replace: str = '', **changes) -> dict:
    """
    A rule payload with defaults.
    """

    return {'target': target, 'part': part, 'match': match, 'replace': replace, **changes}


def request(**changes) -> RequestMessage:
    values = {'method': 'GET', 'url': 'http://example.com/a?x=1', 'http_version': 'HTTP/1.1', 'headers': [('Host', 'example.com'), ('User-Agent', 'curl/8')], 'body': b''}

    return RequestMessage(**{**values, **changes})


def run(rules: List[ReplaceRule], message, in_scope: bool = True):
    direction = 'response' if isinstance(message, ResponseMessage) else 'request'

    return RewriteSet(tuple(rules)).apply(direction, message, in_scope)


def test_header_rules_replace_remove_and_add() -> None:
    """
    A header rule rewrites each line, removes a line replaced by nothing
    and adds a line when its match is empty.
    """

    result = run([
        ReplaceRule('1', 'request', 'header', 'curl/8', 'Phantom'),
        ReplaceRule('2', 'request', 'header', r'^Host: .*$', '', regex=True),
        ReplaceRule('3', 'request', 'header', '', 'X-Debug: 1'),
    ], request())

    assert result.headers == [('User-Agent', 'Phantom'), ('X-Debug', '1')]


def test_first_line_and_regex_groups() -> None:
    """
    A request line rule changes method and URL; a result without the
    line's shape is ignored.
    """

    result = run([ReplaceRule('1', 'request', 'first_line', r'^GET (\S+)\?x=1', r'POST \1?x=2', regex=True)], request())

    assert (result.method, result.url) == ('POST', 'http://example.com/a?x=2')
    assert run([ReplaceRule('1', 'request', 'first_line', ' HTTP/1.1', '')], request()) is None


def test_body_rules_keep_bytes_and_skip_partial_bodies() -> None:
    """
    Body rules match UTF-8 text in raw bytes and leave other bytes alone;
    a body larger than the buffer is not touched.
    """

    body = 'name=東京&bin='.encode() + b'\xff\x00'
    result = run([ReplaceRule('1', 'request', 'body', '東京', 'admin')], request(body=body))

    assert result.body == b'name=admin&bin=\xff\x00'
    assert run([ReplaceRule('1', 'request', 'body', '東京', 'admin')], request(body=body, body_complete=False)) is None


def test_scope_direction_and_disabled_rules() -> None:
    """
    Rules run only in their direction, only when enabled, and in-scope
    rules only for in-scope hosts.
    """

    scoped = ReplaceRule('1', 'request', 'header', '', 'X-Scoped: 1', in_scope_only=True)
    off = ReplaceRule('2', 'request', 'header', '', 'X-Off: 1', enabled=False)
    other = ReplaceRule('3', 'response', 'header', '', 'X-Other: 1')

    assert run([scoped, off, other], request(), in_scope=False) is None
    assert run([scoped, off, other], request(), in_scope=True).headers[-1] == ('X-Scoped', '1')
    assert RewriteSet((scoped,)).touches('request', False) is False
    assert RewriteSet((other,)).touches('response', False) is True


def test_invalid_rules_are_refused() -> None:
    """
    Bad regexes, empty matches outside headers and headers to add without
    a name are refused.
    """

    with pytest.raises(RuleError):
        ReplaceRule('1', 'request', 'header', '(', 'x', regex=True)

    with pytest.raises(RuleError):
        ReplaceRule('1', 'request', 'body', '', 'x')

    with pytest.raises(RuleError):
        ReplaceRule('1', 'request', 'header', '', 'no colon')


def test_catastrophic_regex_times_out_harmlessly() -> None:
    """
    A pattern that backtracks forever leaves the body as it was.
    """

    slow = ReplaceRule('1', 'request', 'body', r'(a+)+$', 'x', regex=True)

    assert run([slow], request(body=b'a' * 5000 + b'!')) is None


def test_rules_rewrite_traffic_without_intercept(
    client:   TestClient,
    vault:    dict,
    echo:     EchoServer,
    settings: Settings,
    pool:     ThreadPoolExecutor,
) -> None:
    """
    With intercept off, request and response rules rewrite real traffic,
    nothing is held, Content-Length follows the new body, and the stored
    flow shows what was sent and flags it as edited.
    """

    assert client.post('/api/v1/proxy/start', json={'vault_id': vault['id']}).json()['running'] is True

    saved = client.put(RULES, json={'rules': [
        rule('request', 'header', '', 'X-Phantom: on'),
        rule('request', 'body', 'secret', 'redacted-value'),
        rule('response', 'body', '"method": "POST"', '"method": "PUT"'),
    ]})

    assert saved.status_code == 200, saved.text
    assert len(saved.json()['rules']) == 3

    answer = browse(pool, settings, 'POST', f'{echo.url}/login', content=b'pw=secret').result(timeout=15)

    assert answer.status_code == 200
    assert client.get('/api/v1/proxy/intercept').json()['held'] == []

    received = echo.received[-1]

    assert header(received['headers'], 'x-phantom') == 'on'
    assert received['body'] == 'pw=redacted-value'
    assert header(received['headers'], 'content-length') == str(len('pw=redacted-value'))
    assert json.loads(answer.content)['method'] == 'PUT'
    assert answer.headers.get('content-length') in (None, str(len(answer.content)))

    flow = latest_flow(client, vault['id'])

    assert flow['edited'] is True
    assert flow['intercepted'] is False


def test_rewritten_request_is_what_intercept_holds(
    client:   TestClient,
    vault:    dict,
    echo:     EchoServer,
    settings: Settings,
    pool:     ThreadPoolExecutor,
) -> None:
    """
    With intercept on, the held request already carries the rewrite, and
    forwarding it unchanged sends the rewritten request.
    """

    start(client, vault)
    client.put(RULES, json={'rules': [rule('request', 'header', '', 'X-Phantom: held')]})

    pending = browse(pool, settings, 'GET', f'{echo.url}/page')
    item = held(client)[0]
    detail = client.get(f'/api/v1/proxy/intercept/items/{item["id"]}').json()

    assert ['X-Phantom', 'held'] in detail['headers']

    client.post(f'/api/v1/proxy/intercept/items/{item["id"]}/forward')

    assert pending.result(timeout=15).status_code == 200
    assert header(echo.received[-1]['headers'], 'x-phantom') == 'held'


def test_rules_rewrite_inside_tls_tunnels(
    client:   TestClient,
    vault:    dict,
    tls_echo: EchoServer,
    settings: Settings,
    pool:     ThreadPoolExecutor,
) -> None:
    """
    Rules apply to decrypted HTTPS traffic and keep the tunnel usable for
    the next request.
    """

    trust(client, tls_echo)

    assert client.post('/api/v1/proxy/start', json={'vault_id': vault['id']}).json()['running'] is True

    client.put(RULES, json={'rules': [rule('request', 'first_line', '/old', '/new')]})

    def two() -> List[httpx.Response]:
        with httpx.Client(proxy=f'http://127.0.0.1:{settings.PROXY_PORT}', verify=False, timeout=30, trust_env=False) as browser:
            return [browser.get(f'{tls_echo.url}/old'), browser.post(f'{tls_echo.url}/old/x', content=b'abc')]

    answers = pool.submit(two).result(timeout=30)

    assert [answer.status_code for answer in answers] == [200, 200]
    assert [record['path'] for record in tls_echo.received] == ['/new', '/new/x']
    assert tls_echo.received[-1]['body'] == 'abc'


def test_api_validates_persists_and_tests(client: TestClient, settings: Settings) -> None:
    """
    Bad rules are refused with the rule index; saved rules survive a
    reload from their stored form; the tester shows the result without
    saving.
    """

    refused = client.put(RULES, json={'rules': [rule('request', 'header', 'a', 'b'), rule('request', 'body', '(', 'x', regex=True)]})

    assert refused.status_code == 422
    assert refused.json()['error']['details'] == {'index': 1, 'field': 'match'}
    assert client.get(RULES).json()['rules'] == []

    client.put(RULES, json={'rules': [rule('request', 'header', 'curl', 'phantom', comment='ua')]})

    saved = client.get(RULES).json()['rules']

    assert saved[0]['comment'] == 'ua'
    assert parse_rewrites(saved).rules[0].replace == 'phantom'

    tested = client.post(f'{RULES}/test', json={
        'rules':  [rule('request', 'header', '', 'X-A: 1')],
        'sample': {'method': 'GET', 'url': 'http://example.com/', 'headers': [['User-Agent', 'curl']]},
    }).json()

    assert tested['changed'] is True
    assert tested['headers'] == [['User-Agent', 'curl'], ['X-A', '1']]
    assert tested['first_line'] == 'GET http://example.com/ HTTP/1.1'
    assert client.get(RULES).json()['rules'][0]['replace'] == 'phantom'
