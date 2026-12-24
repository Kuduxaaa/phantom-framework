"""
Provider REST contracts: create (presets, defaults), read, change,
remove; the provider agent in the registry; its internal token kept out
of the token API and authentication; grants; test and model discovery;
the sharing preview; usage; user-only routes.
"""

from app.core.agents.presets import READ_ONLY
from tests.agent_support import bearer, default_token
from tests.provider_support import BRIDGE, PROVIDERS, conversation, create_provider, install, send, task_done, wait_for


def test_create_read_update_and_delete(client):
    install(client, [])
    created = create_provider(client, price_input_per_mtok=0.5, budget_daily_tokens=50_000)

    assert created['kind'] == 'ollama' and created['mode'] == 'local'
    assert created['local_host'] == '127.0.0.1' and created['local_port'] == 11434
    assert created['grants'] == READ_ONLY.to_json() and created['preset'] == 'read_only'
    assert created['auto_approve'] == [] and created['has_secret'] is False
    assert created['capabilities']['function_calling'] is True
    assert created['agent_id'].startswith('agt_')

    listed = client.get(PROVIDERS).json()

    assert [row['id'] for row in listed] == [created['id']]

    changed = client.patch(f'{PROVIDERS}/{created["id"]}', json={'display_name': 'GPU box', 'max_output_tokens': 4096, 'price_input_per_mtok': None}).json()

    assert changed['display_name'] == 'GPU box' and changed['max_output_tokens'] == 4096 and changed['price_input_per_mtok'] is None

    agent = client.get(f'/api/v1/connections/agents/{created["agent_id"]}').json()

    assert agent['connection_type'] == 'provider' and agent['display_name'] == 'GPU box' and agent['status'] == 'connected'
    assert agent['provider'] == {'id': created['id'], 'kind': 'ollama', 'model': 'scripted-small', 'mode': 'local'}

    disabled = client.patch(f'{PROVIDERS}/{created["id"]}', json={'enabled': False}).json()

    assert disabled['enabled'] is False
    assert client.get(f'/api/v1/connections/agents/{created["agent_id"]}').json()['status'] == 'disconnected'

    assert client.delete(f'{PROVIDERS}/{created["id"]}').status_code == 204
    assert client.get(f'{PROVIDERS}/{created["id"]}').status_code == 404
    assert client.get(f'/api/v1/connections/agents/{created["agent_id"]}').json()['status'] == 'revoked'


def test_the_internal_token_is_not_a_personal_access_token(client):
    created = create_provider(client)

    assert client.get('/api/v1/connections/tokens').json() == []

    agent = client.get(f'/api/v1/connections/agents/{created["agent_id"]}').json()

    assert client.get(f'/api/v1/connections/tokens/{agent["token_id"]}').status_code == 404
    assert client.post(f'/api/v1/connections/tokens/{agent["token_id"]}/revoke').status_code == 404
    assert client.get('/api/v1/connections/status').json()['tokens_total'] == 0


def test_routes_are_user_only(client):
    token = default_token(client)

    for method, path in (('get', PROVIDERS), ('post', PROVIDERS), ('get', f'{PROVIDERS}/usage'), ('put', f'{PROVIDERS}/1/secret')):
        response = getattr(client, method)(path, headers=bearer(token), **({'json': {}} if method != 'get' else {}))

        assert response.status_code == 403, (method, path, response.text)


def test_presets_and_unknown_kinds(client):
    catalog = client.get(f'{PROVIDERS}/catalog').json()
    kinds = {row['kind']: row for row in catalog['presets']}

    assert set(kinds) == {'openai', 'anthropic', 'deepseek', 'gemini', 'openai_compatible', 'ollama', 'lmstudio'}
    assert kinds['ollama']['base_url'] == 'http://127.0.0.1:11434/v1' and kinds['ollama']['mode'] == 'local'
    assert kinds['lmstudio']['base_url'] == 'http://127.0.0.1:1234/v1'
    assert kinds['anthropic']['adapter'] == 'anthropic' and kinds['gemini']['adapter'] == 'gemini'
    assert {row['key'] for row in catalog['grant_presets']} >= {'read_only', 'full_access'}

    remote = client.post(PROVIDERS, json={'kind': 'anthropic', 'display_name': 'Claude', 'base_url': 'https://api.anthropic.com'}).json()

    assert remote['mode'] == 'remote' and remote['local_host'] is None

    assert client.post(PROVIDERS, json={'kind': 'mystery', 'display_name': 'x', 'base_url': 'https://a.example'}).status_code == 422
    assert client.post(PROVIDERS, json={'kind': 'openai', 'display_name': 'x', 'base_url': 'https://a.example', 'model': '../etc'}).status_code == 422


def test_grants_change_like_a_tokens_and_drop_lost_auto_approvals(client):
    created = create_provider(client)
    widened = client.put(f'{PROVIDERS}/{created["id"]}/grants', json={'preset': 'research_assistant', 'auto_approve': ['notes.create', 'findings.update']}).json()

    assert widened['preset'] == 'research_assistant' and widened['auto_approve'] == ['findings.update', 'notes.create']

    narrowed = client.put(f'{PROVIDERS}/{created["id"]}/grants', json={'preset': 'read_only'}).json()

    assert narrowed['preset'] == 'read_only' and narrowed['auto_approve'] == []
    assert client.put(f'{PROVIDERS}/{created["id"]}/grants', json={'preset': 'nope'}).status_code == 422


def test_test_and_model_discovery(client):
    install(client, [])
    created = create_provider(client)
    result = client.post(f'{PROVIDERS}/{created["id"]}/test').json()

    assert result['ok'] is True and result['model_count'] == 2 and result['code'] is None
    assert client.get(f'{PROVIDERS}/{created["id"]}').json()['last_test']['ok'] is True
    assert [model['id'] for model in client.get(f'{PROVIDERS}/{created["id"]}/models').json()] == ['scripted-small', 'scripted-large']


def test_the_sharing_preview(client):
    install(client, [])
    created = create_provider(client)
    preview = client.post(f'{PROVIDERS}/{created["id"]}/preview', json={
        'refs':     [{'kind': 'flow', 'id': 4}, {'kind': 'note', 'id': 2}, {'kind': 'attack', 'id': 1}],
    }).json()

    assert preview['destination'] == '127.0.0.1:11434' and preview['mode'] == 'local'
    assert preview['sensitive'] == 1 and preview['redacted'] is True
    assert [(ref['kind'], ref['sensitive'], ref['visible']) for ref in preview['refs']] == [('flow', True, True), ('note', False, True), ('attack', False, False)]
    assert preview['tools_offered'] > 10 and preview['tools_ask'] == 0
    assert 'untrusted' in preview['notice']


def test_usage_filters_and_separates_estimates(client):
    from app.agents.providers.types import DoneEvent, TextDelta, UsageEvent

    install(client, [[TextDelta('x'), UsageEvent(100, 50), DoneEvent()]])
    priced = create_provider(client, price_input_per_mtok=3.0, price_output_per_mtok=15.0)
    chat = conversation(client, priced)

    send(client, chat['id'], 'hello')
    wait_for(lambda: task_done(client))

    summary = client.get(f'{PROVIDERS}/usage', params={'days': 7, 'provider_id': priced['id']}).json()

    assert summary['days'] == 7
    assert summary['totals'] == {'calls': 1, 'input_tokens': 100, 'output_tokens': 50, 'estimated_cost': 0.00105, 'unpriced_calls': 0}
    assert summary['by_provider'][0]['label'] == 'Local model'
    assert len(summary['by_day']) == 1

    empty = client.get(f'{PROVIDERS}/usage', params={'provider_id': priced['id'] + 99}).json()

    assert empty['totals']['calls'] == 0 and empty['totals']['estimated_cost'] is None


def test_provider_conversations_carry_model_and_confirmation(client):
    created = create_provider(client)
    chat = conversation(client, created, confirm=False, model='scripted-large')

    assert chat['model'] == 'scripted-large' and chat['sharing_confirmed_at'] is None and chat['provider_id'] == str(created['id'])

    updated = client.patch(f'{BRIDGE}/conversations/{chat["id"]}', json={'model': 'scripted-small', 'confirm_sharing': True}).json()

    assert updated['model'] == 'scripted-small' and updated['sharing_confirmed_at'] is not None
