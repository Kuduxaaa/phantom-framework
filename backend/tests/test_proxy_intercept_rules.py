"""
Intercept filter rule tests through the API and the running proxy: which
messages are held, validation, persistence, events and the rule tester.
"""

from concurrent.futures import ThreadPoolExecutor
from typing import List

from fastapi.testclient import TestClient

from app.config import Settings
from app.runtime.intercept import RULES_SETTING
from app.services.setting_service import SettingService
from tests.test_proxy_intercept import (  # noqa: F401
    EchoServer,
    browse,
    echo,
    held,
    latest_flow,
    pool,
    start,
)
from tests.test_proxy_settings import build_client


RULES = '/api/v1/proxy/intercept/rules'


def rule(field: str, operator: str, value: str, **changes) -> dict:
    """
    A rule payload with defaults.

    Args:
        field: Tested field.
        operator: Comparison.
        value: Value.
        **changes: Other attributes.

    Returns:
        Rule object as sent by a client.
    """

    return {
        'action':   'include',
        'target':   'request',
        'field':    field,
        'operator': operator,
        'value':    value,
        **changes,
    }


def test_exclude_rule_lets_matching_requests_through(
    client:   TestClient,
    workspace:    dict,
    echo:     EchoServer,
    settings: Settings,
    pool:     ThreadPoolExecutor,
) -> None:
    """
    A request matching an exclude rule is forwarded without being held or
    flagged; other requests are still held.
    """

    start(client, workspace)

    state = client.put(RULES, json={'rules': [rule('path', 'ends_with', '.png', action='exclude')]}).json()

    assert state['enabled'] is True
    assert [item['value'] for item in state['rules']] == ['.png']

    assert browse(pool, settings, 'GET', f'{echo.url}/logo.png').result(timeout=10).status_code == 200
    assert client.get('/api/v1/proxy/intercept').json()['held'] == []

    flow = latest_flow(client)

    assert flow['path'] == '/logo.png'
    assert flow['intercepted'] is False

    pending = browse(pool, settings, 'GET', f'{echo.url}/page')
    item = held(client)[0]

    assert item['url'].endswith('/page')

    client.post(f'/api/v1/proxy/intercept/items/{item["id"]}/forward')

    assert pending.result(timeout=10).status_code == 200
    assert [record['path'] for record in echo.received] == ['/logo.png', '/page']


def test_include_rule_holds_only_matching_requests(
    client:   TestClient,
    workspace:    dict,
    echo:     EchoServer,
    settings: Settings,
    pool:     ThreadPoolExecutor,
) -> None:
    """
    With an include rule, only matching requests are held; a header rule
    matches the request headers case-insensitively by name.
    """

    start(client, workspace)

    client.put(RULES, json={'rules': [
        rule('method', 'equals', 'post'),
        rule('header', 'equals', 'yes', header_name='X-Hold'),
    ]})

    assert browse(pool, settings, 'GET', f'{echo.url}/free').result(timeout=10).status_code == 200
    assert client.get('/api/v1/proxy/intercept').json()['held'] == []

    pending = browse(pool, settings, 'POST', f'{echo.url}/submit', content=b'x')
    item = held(client)[0]

    assert item['method'] == 'POST'

    client.post(f'/api/v1/proxy/intercept/items/{item["id"]}/forward')
    pending.result(timeout=10)

    pending = browse(pool, settings, 'GET', f'{echo.url}/flagged', headers={'x-hold': 'yes'})
    item = held(client)[0]

    assert item['url'].endswith('/flagged')

    client.post(f'/api/v1/proxy/intercept/items/{item["id"]}/forward')
    pending.result(timeout=10)


def test_response_rules_and_direction(
    client:   TestClient,
    workspace:    dict,
    echo:     EchoServer,
    settings: Settings,
    pool:     ThreadPoolExecutor,
) -> None:
    """
    Response rules read the response (mime) and the originating request
    (path); request-only include rules leave responses alone.
    """

    start(client, workspace, requests=False, responses=True)

    client.put(RULES, json={'rules': [
        rule('mime', 'equals', 'text/html', target='response'),
        rule('path', 'equals', '/never', target='request'),
    ]})

    assert browse(pool, settings, 'GET', f'{echo.url}/json').result(timeout=10).status_code == 200
    assert client.get('/api/v1/proxy/intercept').json()['held'] == []

    client.put(RULES, json={'rules': [
        rule('mime', 'equals', 'text/html', target='response'),
        rule('path', 'starts_with', '/api/', target='response'),
    ]})

    assert browse(pool, settings, 'GET', f'{echo.url}/other').result(timeout=10).status_code == 200
    assert client.get('/api/v1/proxy/intercept').json()['held'] == []

    for url in (f'{echo.url}/api/users', f'{echo.url}/json'):
        if url.endswith('/json'):
            client.put(RULES, json={'rules': [rule('mime', 'equals', 'APPLICATION/JSON', target='response')]})

        pending = browse(pool, settings, 'GET', url)
        item = held(client)[0]

        assert item['direction'] == 'response'
        assert item['url'] == url

        client.post(f'/api/v1/proxy/intercept/items/{item["id"]}/forward')

        assert pending.result(timeout=10).status_code == 200


def test_new_rules_release_unselected_held_messages(
    client:   TestClient,
    workspace:    dict,
    echo:     EchoServer,
    settings: Settings,
    pool:     ThreadPoolExecutor,
) -> None:
    """
    Held messages the new rules no longer select are forwarded unchanged
    with reason 'disabled'; the others stay held.
    """

    start(client, workspace)

    first = browse(pool, settings, 'GET', f'{echo.url}/keep')
    second = browse(pool, settings, 'GET', f'{echo.url}/skip')

    held(client, count=2)

    state = client.put(RULES, json={'rules': [rule('path', 'equals', '/skip', action='exclude')]}).json()

    assert second.result(timeout=10).status_code == 200
    assert [item['url'].rsplit('/', 1)[-1] for item in state['held']] == ['keep']

    client.post('/api/v1/proxy/intercept/release')

    assert first.result(timeout=10).status_code == 200


def test_rules_validation(client: TestClient) -> None:
    """
    Invalid rules are rejected with 422 naming the rule index and field,
    and nothing is saved.
    """

    valid = rule('host', 'equals', 'example.com')

    cases = [
        (rule('status', 'equals', '500', target='both'),     'target'),
        (rule('mime', 'equals', 'text/html'),                'target'),
        (rule('header', 'equals', 'x'),                      'header_name'),
        (rule('path', 'equals', '/', header_name='X-A'),     'header_name'),
        (rule('path', 'regex', '(unclosed'),                 'value'),
    ]

    for invalid, field in cases:
        response = client.put(RULES, json={'rules': [valid, invalid]})
        error = response.json()['error']

        assert response.status_code == 422
        assert error['code'] == 'invalid_value'
        assert error['details'] == {'index': 1, 'field': field}
        assert error['message'].startswith(f'Rule 1: {field}: ')

    duplicate = {**valid, 'id': '7d4f6a52-4b1e-4c4e-9a43-2a0f7b6c1d10'}
    response = client.put(RULES, json={'rules': [duplicate, duplicate]})

    assert response.status_code == 422
    assert response.json()['error']['details'] == {'index': 1, 'field': 'id'}

    structural = [
        {'rules': [rule('path', 'like', '/')]},
        {'rules': [rule('cookie', 'equals', '/')]},
        {'rules': [{**valid, 'id': 'not-a-uuid'}]},
        {'rules': [{**valid, 'value': 'x' * 513}]},
        {'rules': [{**valid, 'bogus': True}]},
        {'rules': [valid] * 201},
        {},
    ]

    for body in structural:
        response = client.put(RULES, json=body)

        assert response.status_code == 422

    assert client.get('/api/v1/proxy/intercept').json()['rules'] == []

    response = client.put(RULES, json={'rules': [valid] * 200})

    assert response.status_code == 200
    assert len({item['id'] for item in response.json()['rules']}) == 200


def test_rules_persist_across_restart(settings: Settings) -> None:
    """
    Rules are saved with their ids, order and attributes; invalid stored
    rules are skipped at startup instead of failing it.
    """

    saved = [
        rule('path', 'ends_with', '.css', action='exclude', note='static'),
        rule('header', 'contains', 'Bearer', header_name='Authorization', negate=True, enabled=False),
        rule('status', 'regex', '^5', target='response'),
    ]

    with build_client(settings) as client:
        rules = client.put(RULES, json={'rules': saved}).json()['rules']

    assert [item['field'] for item in rules] == ['path', 'header', 'status']
    assert rules[0]['note'] == 'static'
    assert rules[1]['enabled'] is False and rules[1]['negate'] is True

    with build_client(settings, create_schema=False) as client:
        assert client.get('/api/v1/proxy/intercept').json()['rules'] == rules

        async def corrupt() -> None:
            """
            Store a list mixing invalid and valid rules.
            """

            container = client.app.state.container

            async with container.session_factory() as session:
                await SettingService(session, container.bus).set(RULES_SETTING, [
                    {'field': 'nonsense'},
                    {**rules[0], 'operator': 'regex', 'value': '(unclosed'},
                    rules[2],
                    42,
                ])

        client.portal.call(corrupt)

    with build_client(settings, create_schema=False) as client:
        assert client.get('/api/v1/proxy/intercept').json()['rules'] == [rules[2]]


def test_updated_event_carries_rules(client: TestClient) -> None:
    """
    Replacing the rules announces intercept.updated with the rules; an
    identical list is not announced again.
    """

    subscription = client.app.state.container.bus.subscribe()

    rules = client.put(RULES, json={'rules': [rule('host', 'wildcard', '*.example.com')]}).json()['rules']
    client.put(RULES, json={'rules': rules})

    async def drain() -> List[dict]:
        """
        Collect the events published so far.
        """

        events = []

        while not subscription._queue.empty():
            events.append(subscription._queue.get_nowait().to_message())

        return events

    seen = client.portal.call(drain)
    subscription.close()

    updates = [message for message in seen if message['type'] == 'intercept.updated']

    assert len(updates) == 1
    assert updates[0]['data']['rules'] == rules
    assert 'held' not in updates[0]['data']


def test_rule_tester(client: TestClient) -> None:
    """
    The tester runs one rule, a list or the saved rules against a sample
    and explains the verdict without changing anything.
    """

    sample = {
        'method':  'POST',
        'url':     'https://api.example.com/v1/login?next=/',
        'headers': [['Content-Type', 'application/json']],
        'body':    '{"user": "alice"}',
    }

    single = client.post(f'{RULES}/test', json={
        'rule':   rule('body', 'contains', '"alice"', target='both'),
        'sample': sample,
    }).json()

    assert single['direction'] == 'request'
    assert single['held'] is True
    assert single['verdict'] == 'included'
    assert single['results'][0]['matched'] is True and single['results'][0]['applies'] is True

    listed = client.post(f'{RULES}/test', json={
        'rules':  [
            rule('host', 'ends_with', '.example.com'),
            rule('path', 'equals', '/v1/login', action='exclude'),
            rule('status', 'equals', '200', target='response'),
        ],
        'sample': sample,
    }).json()

    assert listed['held'] is False
    assert listed['verdict'] == 'excluded'
    assert [(item['index'], item['applies'], item['matched']) for item in listed['results']] == [
        (0, True, True),
        (1, True, True),
        (2, False, False),
    ]

    response_sample = {**sample, 'status_code': 503, 'headers': [['Content-Type', 'text/html; charset=utf-8']]}

    tested = client.post(f'{RULES}/test', json={
        'rules':  [rule('mime', 'equals', 'text/html', target='response'), rule('status', 'starts_with', '5', target='response')],
        'sample': response_sample,
    }).json()

    assert tested['direction'] == 'response'
    assert [item['matched'] for item in tested['results']] == [True, True]

    client.put(RULES, json={'rules': [rule('method', 'equals', 'GET')]})

    saved = client.post(f'{RULES}/test', json={'sample': sample}).json()

    assert saved['verdict'] == 'not_included'
    assert len(saved['results']) == 1

    both = client.post(f'{RULES}/test', json={'rule': rule('host', 'equals', 'x'), 'rules': [], 'sample': sample})
    invalid = client.post(f'{RULES}/test', json={'rule': rule('path', 'regex', '('), 'sample': sample})

    assert both.status_code == 422
    assert invalid.status_code == 422
    assert invalid.json()['error']['details'] == {'index': 0, 'field': 'value'}
    assert len(client.get('/api/v1/proxy/intercept').json()['rules']) == 1
