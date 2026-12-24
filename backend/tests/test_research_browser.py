"""
The research browser: its command line (dedicated profile, Phantom's
proxy with loopback included, certificates accepted by pin, DevTools on
loopback, Chrome's background traffic off), refusals (no capture into
the workspace, agents, deleting a running profile), and a real launch with
a Chromium found on the machine whose page load lands in the workspace's
history (skipped where no browser is installed).
"""

import os
import time

from pathlib import Path

import pytest

from fastapi.testclient import TestClient
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.config import Settings
from app.core.browser.launch import VENDOR_HOSTS, arguments, find_executable
from app.core.exceptions import InvalidStateError
from app.database import build_engine
from app.main import create_app
from tests.capture_support import sized_server, start_proxy, stored_flows
from tests.conftest import _create_schema, free_port


API = '/api/v1'


def test_the_command_line_isolates_and_routes_the_browser(tmp_path: Path) -> None:
    args = arguments(tmp_path / 'workspace-3', '127.0.0.1:8080', 9333, 'PIN=', 'http://phantom/')

    assert f'--user-data-dir={tmp_path / "workspace-3"}' in args
    assert '--proxy-server=http://127.0.0.1:8080' in args and f'--proxy-bypass-list={";".join(("<-loopback>", *VENDOR_HOSTS))}' in args
    assert '--ignore-certificate-errors-spki-list=PIN=' in args
    assert '--remote-debugging-port=9333' in args and '--remote-debugging-address=127.0.0.1' in args
    assert '--disable-background-networking' in args and '--disable-sync' in args
    assert args[-1] == 'http://phantom/' and '--headless=new' not in args
    assert '--headless=new' in arguments(tmp_path, 'h:1', 1, 'p', 'u', headless=True)
    assert find_executable(str(tmp_path / 'missing')) is None


def test_launch_needs_capture_into_the_workspace_and_the_user(client: TestClient, workspace: dict) -> None:
    with pytest.raises(InvalidStateError, match='capturing'):
        client.app.state.container.browser.launch()

    status = client.get(f'{API}/browser').json()

    assert status['sessions'] == [] and status['profile'] is False
    assert client.delete(f'{API}/browser').status_code == 204


@pytest.fixture
def headless(tmp_path: Path):
    executable = find_executable(os.environ.get('PHANTOM_BROWSER'))

    if executable is None:
        pytest.skip('no Chrome or Chromium on this machine')

    settings = Settings(
        DATABASE_URL     = f'sqlite+aiosqlite:///{(tmp_path / "test.db").as_posix()}',
        PROXY_PORT       = free_port(),
        PROXY_CA_DIR     = tmp_path / 'ca',
        CONFIG_KEY_FILE  = tmp_path / 'config.key',
        FILES_DIR        = tmp_path / 'files',
        BROWSER_DIR      = tmp_path / 'browser',
        BROWSER_HEADLESS = True,
    )

    import asyncio

    asyncio.run(_create_schema(settings.DATABASE_URL))
    factory = async_sessionmaker(build_engine(settings.DATABASE_URL), class_=AsyncSession, expire_on_commit=False)

    with TestClient(create_app(settings, factory)) as client:
        yield client, settings


def test_a_launched_browser_is_captured_into_its_workspace(headless) -> None:
    client, settings = headless
    client.patch(f'{API}/workspace', json={'name': 'Lab', 'target_domain': '127.0.0.1'})

    with sized_server() as base:
        start_proxy(client)
        runtime = client.app.state.container.browser
        session = runtime.launch(start_url=f'{base}/from-the-browser')

        try:
            deadline = time.monotonic() + 30

            while time.monotonic() < deadline and not any(flow.path == '/from-the-browser' for flow in stored_flows(client)):
                time.sleep(0.3)

            assert any(flow.path == '/from-the-browser' and flow.source.value == 'proxy' for flow in stored_flows(client))
            assert client.delete(f'{API}/browser/profile').status_code == 409

        finally:
            runtime.stop()

    assert not session.running
    assert client.delete(f'{API}/browser/profile').status_code == 204
    assert not (settings.BROWSER_DIR / 'workspace').exists()
