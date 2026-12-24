"""
Provider credentials: encrypted at rest with the configuration key,
never returned by the API (only `has_secret` and the last four
characters), and unreachable from MCP, resources and the capability
registry.
"""

import ast

from pathlib import Path

from sqlalchemy import select

from app.mcp.capabilities import CAPABILITIES
from app.models import SystemConfig
from tests.agent_support import bearer, default_token
from tests.provider_support import PROVIDERS


SECRET = 'sk-proj-VERYSECRETVALUE-9f8e7d6c5b4a'

MCP_ROOT = Path(__file__).resolve().parents[1] / 'app' / 'mcp'

FORBIDDEN = ('app.services.providers', 'app.models.system_config', 'app.repositories.ai_provider', 'SystemConfig', 'SecretStore', 'FernetSecretStore')


def stored(client) -> list:
    """
    Every stored configuration row.
    """

    async def read():
        async with client.app.state.container.session_factory() as session:
            return list((await session.execute(select(SystemConfig))).scalars().all())

    return client.portal.call(read)


def test_the_api_never_returns_a_credential(client):
    created = client.post(PROVIDERS, json={'kind': 'openai', 'display_name': 'Cloud', 'base_url': 'https://api.openai.com/v1', 'secret': SECRET})

    assert created.status_code == 201
    assert SECRET not in created.text
    assert created.json()['has_secret'] is True and created.json()['secret_last4'] == SECRET[-4:]
    assert created.headers['cache-control'] == 'no-store'

    provider_id = created.json()['id']
    replaced = client.put(f'{PROVIDERS}/{provider_id}/secret', json={'value': SECRET + 'X'})

    assert SECRET not in replaced.text and replaced.json()['secret_last4'] == (SECRET + 'X')[-4:]

    for path in ('', f'/{provider_id}', '/usage', '/catalog'):
        assert SECRET not in client.get(f'{PROVIDERS}{path}').text

    assert SECRET not in client.get('/api/v1/connections/agents').text
    assert SECRET not in client.get('/api/v1/connections/activity').text

    rows = stored(client)

    assert len(rows) == 1 and rows[0].is_encrypted and SECRET not in rows[0].value

    cleared = client.delete(f'{PROVIDERS}/{provider_id}/secret').json()

    assert cleared['has_secret'] is False and cleared['secret_last4'] is None and stored(client) == []


def test_no_mcp_module_can_reach_the_credential_store():
    for path in MCP_ROOT.rglob('*.py'):
        tree = ast.parse(path.read_text(encoding='utf-8'))

        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom):
                names = [node.module or ''] + [alias.name for alias in node.names]
            elif isinstance(node, ast.Import):
                names = [alias.name for alias in node.names]
            else:
                continue

            assert not any(name.startswith(FORBIDDEN) or name in FORBIDDEN for name in names), (path, names)


def test_the_capability_registry_has_no_provider_management_tools(client):
    providers = next(item for item in CAPABILITIES if item.name == 'Model providers')

    assert providers.mcp == () and 'deliberately absent' in providers.note['mcp']

    tools = client.app.state.mcp_requirements

    assert not any('provider' in name or 'secret' in name or 'credential' in name for name in tools)


def test_mcp_tools_and_resources_never_show_it(client):
    client.post(PROVIDERS, json={'kind': 'openai', 'display_name': 'Cloud', 'base_url': 'https://api.openai.com/v1', 'secret': SECRET})

    headers = {**bearer(default_token(client)), 'Accept': 'application/json, text/event-stream'}

    def rpc(method: str, params: dict, ident: int) -> str:
        response = client.post('/mcp', headers=headers, json={'jsonrpc': '2.0', 'id': ident, 'method': method, 'params': params})

        return response.text

    calls = [('tools/call', {'name': name, 'arguments': {}}) for name in ('system_info', 'workspace_get', 'proxy_settings_get', 'proxy_status')]
    calls += [('resources/read', {'uri': 'phantom://workspace'}), ('tools/list', {}), ('resources/list', {})]

    for ident, (method, params) in enumerate(calls, start=1):
        assert SECRET not in rpc(method, params, ident)
        assert SECRET[-12:] not in rpc(method, params, ident + 100)
