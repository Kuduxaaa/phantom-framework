"""
The access token of an exposed workstation: without one nothing changes;
with one the API and the realtime socket refuse requests until a sign-in
sets the session cookie (or a script sends the bearer token), the cookie
holds an HMAC rather than the token, wrong tokens are refused and
repeated failures throttled, sign-out forgets the session, and the
health check, the sign-in routes and `/mcp` keep their own rules.
"""

from pathlib import Path
from typing import Iterator

import asyncio
import pytest

from fastapi.testclient import TestClient
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker
from starlette.websockets import WebSocketDisconnect

from app.api.access import MAX_FAILURES, session_value
from app.config import Settings
from app.database import build_engine
from app.main import create_app
from tests.agent_support import bearer, issue_token
from tests.conftest import _create_schema, free_port


TOKEN = 'correct horse battery staple'

API = '/api/v1'


@pytest.fixture
def guarded(tmp_path: Path) -> Iterator[TestClient]:
    settings = Settings(
        DATABASE_URL    = f'sqlite+aiosqlite:///{(tmp_path / "test.db").as_posix()}',
        PROXY_PORT      = free_port(),
        PROXY_CA_DIR    = tmp_path / 'ca',
        CONFIG_KEY_FILE = tmp_path / 'config.key',
        FILES_DIR       = tmp_path / 'files',
        ACCESS_TOKEN    = TOKEN,
    )

    asyncio.run(_create_schema(settings.DATABASE_URL))
    factory = async_sessionmaker(build_engine(settings.DATABASE_URL), class_=AsyncSession, expire_on_commit=False)

    with TestClient(create_app(settings, factory)) as client:
        yield client


def test_without_a_token_nothing_is_required(client: TestClient) -> None:
    assert client.get(f'{API}/access/session').json() == {'required': False, 'signed_in': True}
    assert client.get(f'{API}/workspace').status_code == 200


def test_the_api_and_socket_need_the_token(guarded: TestClient) -> None:
    refused = guarded.get(f'{API}/workspace')

    assert refused.status_code == 401 and refused.json()['error']['code'] == 'login_required'
    assert guarded.get(f'{API}/system/health').status_code == 200
    assert guarded.get(f'{API}/access/session').json() == {'required': True, 'signed_in': False}

    with pytest.raises(WebSocketDisconnect) as closed:
        with guarded.websocket_connect(f'{API}/ws') as socket:
            socket.receive_json()

    assert closed.value.code == 4401
    assert guarded.get(f'{API}/workspace', headers={'Authorization': f'Bearer {TOKEN}'}).status_code == 200
    assert guarded.get(f'{API}/workspace', headers={'Authorization': 'Bearer wrong'}).status_code == 401


def test_sign_in_sets_an_hmac_cookie_and_sign_out_forgets_it(guarded: TestClient) -> None:
    wrong = guarded.post(f'{API}/access/session', json={'token': 'nope'})

    assert wrong.status_code == 401 and wrong.json()['error']['code'] == 'invalid_token'

    signed = guarded.post(f'{API}/access/session', json={'token': TOKEN})
    cookie = signed.headers['set-cookie']

    assert signed.json() == {'required': True, 'signed_in': True}
    assert 'HttpOnly' in cookie and 'SameSite=strict' in cookie and TOKEN not in cookie and session_value(TOKEN) in cookie
    assert guarded.get(f'{API}/workspace').status_code == 200

    assert guarded.delete(f'{API}/access/session').status_code == 204

    guarded.cookies.clear()

    assert guarded.get(f'{API}/workspace').status_code == 401


def test_repeated_failures_are_throttled(guarded: TestClient) -> None:
    for _ in range(MAX_FAILURES):
        assert guarded.post(f'{API}/access/session', json={'token': 'nope'}).status_code == 401

    assert guarded.post(f'{API}/access/session', json={'token': TOKEN}).status_code == 429


def test_an_agent_token_is_enough_where_agents_are_authenticated(guarded: TestClient) -> None:
    """
    An exposed workstation's agents cannot know the access token. Their
    own token opens MCP and the Bridge, which check it, and nothing else.
    """

    guarded.headers['Authorization'] = f'Bearer {TOKEN}'
    token, _ = issue_token(guarded, preset='full_access')
    del guarded.headers['Authorization']

    unknown = guarded.get(f'{API}/bridge/conversations', headers=bearer('phm_pat_unknown'))

    assert guarded.post(f'{API}/bridge/hello', json={'protocol': '1', 'client': {'name': 'Scout', 'version': '1'}, 'capabilities': ['messages']}, headers=bearer(token)).status_code == 200
    assert unknown.status_code == 401 and unknown.json()['error']['code'] == 'invalid_token'
    assert guarded.get(f'{API}/bridge/conversations').json()['error']['code'] == 'login_required'
    assert 'login_required' not in guarded.get(f'{API}/mcp', headers=bearer('phm_pat_unknown')).text
    assert guarded.get(f'{API}/workspace', headers=bearer(token)).status_code == 403
