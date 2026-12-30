"""
Plugin lifecycle and isolation: consent before anything runs, refused
packages, updates that keep or lose consent, pinning, failures that
disable a plugin without touching Phantom, what a plugin can see, and
that agents can neither manage nor call plugins.
"""

import json

import pytest

from fastapi.testclient import TestClient

from app.core.plugins import host
from tests.agent_support import bearer, issue_token
from tests.notes_support import JWT
from tests.plugins_support import API, enable, installed, manifest, package, upload
from tests.reports_support import call, create_report, report_url


def export(client: TestClient, workspace: dict, plugin: str = 'sample', fmt: str = 'csv', **params):
    """
    Export a report with a plugin format.
    """

    report = create_report(client, template='bug_bounty', title='Plugin report')

    return client.get(f'{report_url(report["id"])}/export', params={'plugin': plugin, 'plugin_format': fmt, 'force': True, **params})


def test_a_plugin_runs_only_after_the_user_grants_its_permissions(client: TestClient, workspace: dict) -> None:
    """
    Installed disabled; a partial grant is refused; once granted, its
    report format exports a file with its extension and media type.
    """

    plugin = upload(client, package())

    assert plugin['enabled'] is False and plugin['disabled_reason'] == 'new'
    assert plugin['permissions'] == [{'id': 'reports.read', 'description': plugin['permissions'][0]['description'], 'granted': False}]
    assert len(plugin['digest']) == 64 and plugin['contributions'][0]['kind'] == 'report_format'
    assert client.get(f'{API}/contributions').json() == []
    assert export(client, workspace).status_code == 409

    refused = client.post(f'{API}/sample/enable', json={'permissions': []})

    assert refused.status_code == 422 and refused.json()['error']['details']['missing'] == ['reports.read']

    enabled = enable(client, plugin)
    response = export(client, workspace)

    assert enabled['enabled'] and enabled['permissions'][0]['granted']
    assert response.status_code == 200, response.text
    assert response.text == 'title\nPlugin report\n'
    assert response.headers['content-type'].startswith('text/csv')
    assert 'filename="plugin-report.csv"' in response.headers['content-disposition']
    assert [item['id'] for item in client.get(f'{API}/contributions', params={'kind': 'report_format'}).json()] == ['csv']


@pytest.mark.parametrize('spec, extra, reason', [
    (manifest(permissions=[]), None, 'report_formats need the reports.read permission'),
    (manifest(permissions=['reports.read', 'flows.import']), None, 'flows.import is asked for but nothing uses it'),
    (manifest(sdk=2), None, 'SDK 1'),
    (manifest(id='Bad_Id'), None, 'lowercase'),
    (manifest(contributes={'report_formats': [{'id': 'h', 'label': 'H', 'handler': 'export', 'extension': 'html', 'media_type': 'text/html'}]}), None, 'HTML and SVG'),
    (manifest(contributes={'report_formats': [{'id': 'c', 'label': 'C', 'handler': '_private', 'extension': 'csv', 'media_type': 'text/csv'}]}), None, 'public function'),
    (manifest(entry='../plugin.py'), None, 'entry'),
    (manifest(extra_field=True), None, 'extra_field'),
    (manifest(), {'../escape.py': b'x'}, 'leaves the package'),
    (manifest(), {'run.sh': b'#!/bin/sh'}, 'only Python, text and data files'),
    (manifest(), {'.hidden.py': b''}, 'hidden'),
    (manifest(id='sample\n'), None, 'lowercase'),
    (manifest(), {'data.txt': b'', 'data.txt/more.txt': b''}, 'both a file and a folder'),
    (manifest(), {'Data.txt': b'', 'data.txt': b''}, 'letter case'),
])
def test_unsafe_or_inconsistent_packages_are_refused(client: TestClient, spec: dict, extra: dict, reason: str) -> None:
    """
    Every rule of the manifest and the archive refuses with a reason, and
    nothing is installed.
    """

    response = client.post(API, files={'file': ('plugin.zip', package(spec, extra=extra), 'application/zip')})

    assert response.status_code == 422, response.text
    assert reason in response.json()['error']['message']
    assert client.get(API).json() == []


def test_compiled_python_in_a_package_is_skipped(client: TestClient) -> None:
    """
    A folder zipped with its __pycache__ installs; the compiled files are
    never unpacked.
    """

    upload(client, package(extra={'__pycache__/plugin.cpython-312.pyc': b'compiled', 'helpers.pyc': b'compiled'}))
    folder = client.app.state.container.settings.PLUGINS_DIR / 'sample' / '1.0.0'

    assert sorted(path.name for path in folder.rglob('*')) == ['phantom-plugin.json', 'plugin.py']


def test_not_a_zip_and_a_missing_manifest_are_refused(client: TestClient) -> None:
    """
    Plain bytes and a zip without a manifest are refused.
    """

    assert 'not a zip' in upload(client, b'hello', expect=422)['error']['message']

    import io
    import zipfile

    buffer = io.BytesIO()

    with zipfile.ZipFile(buffer, 'w') as archive:
        archive.writestr('plugin.py', 'x = 1')

    assert 'phantom-plugin.json is missing' in upload(client, buffer.getvalue(), expect=422)['error']['message']


def test_an_update_keeps_consent_unless_it_asks_for_more(client: TestClient, workspace: dict) -> None:
    """
    A newer version with the same permissions stays enabled; one that
    asks for more is disabled until granted again; older versions and
    changed contents under the same version are refused.
    """

    installed(client, package())

    same = upload(client, package(manifest(version='1.1.0')), expect=201)

    assert same['enabled'] and same['version'] == '1.1.0' and same['previous_version'] == '1.0.0'
    assert upload(client, package(manifest(version='1.1.0')), expect=201)['version'] == '1.1.0'

    wider = manifest(
        version     = '1.2.0',
        permissions = ['reports.read', 'flows.import'],
        contributes = {
            'report_formats': [{'id': 'csv', 'label': 'CSV', 'handler': 'export', 'extension': 'csv', 'media_type': 'text/csv'}],
            'importers':      [{'id': 'any', 'label': 'Any', 'handler': 'export', 'extensions': ['txt']}],
        },
    )
    widened = upload(client, package(wider), expect=201)

    assert widened['enabled'] is False and widened['disabled_reason'] == 'permissions'
    assert {item['id']: item['granted'] for item in widened['permissions']} == {'reports.read': True, 'flows.import': False}
    assert export(client, workspace).status_code == 409

    assert 'uninstall it' in upload(client, package(manifest(version='1.0.5')), expect=409)['error']['message']
    assert 'raise the version' in upload(client, package(wider, source='# changed\ndef export(request):\n    return {}\n'), expect=409)['error']['message']

    assert enable(client, widened)['enabled']


def test_a_pinned_plugin_refuses_updates_until_unpinned(client: TestClient) -> None:
    """
    Pinning keeps the installed version; unpinning allows the update.
    """

    installed(client, package())

    assert client.patch(f'{API}/sample', json={'pinned': True}).json()['pinned'] is True
    assert 'pinned' in upload(client, package(manifest(version='2.0.0')), expect=409)['error']['message']

    client.patch(f'{API}/sample', json={'pinned': False})

    assert upload(client, package(manifest(version='2.0.0')))['version'] == '2.0.0'


def test_failures_stay_in_the_plugin_and_disable_it_after_three(client: TestClient, workspace: dict) -> None:
    """
    A handler that raises answers 502 with its error; Phantom keeps
    working; the third failure in a row disables the plugin.
    """

    installed(client, package(source='def export(request):\n    raise RuntimeError("cannot render")\n'))

    for attempt in range(3):
        response = export(client, workspace)

        assert response.status_code == 502
        assert response.json()['error']['code'] == 'plugin_failed' and 'RuntimeError: cannot render' in response.json()['error']['message']

    plugin = client.get(API).json()[0]

    assert plugin['enabled'] is False and plugin['disabled_reason'] == 'failures' and plugin['failures'] == 3
    assert 'cannot render' in plugin['last_error']
    assert client.get('/api/v1/system/health').status_code == 200


def test_a_slow_plugin_is_stopped_and_a_bad_reply_is_refused(client: TestClient, workspace: dict, monkeypatch: pytest.MonkeyPatch) -> None:
    """
    A handler past the time limit is killed; a reply of the wrong shape
    counts as a failure.
    """

    monkeypatch.setattr(host, 'TIMEOUT_SECONDS', 1.0)
    installed(client, package(source='import time\n\ndef export(request):\n    time.sleep(10)\n'))

    slow = export(client, workspace)

    assert slow.status_code == 502 and 'did not answer within 1 seconds' in slow.json()['error']['message']

    installed(client, package(manifest(version='1.0.1'), source='def export(request):\n    return {"wrong": 1}\n'))

    shaped = export(client, workspace)

    assert shaped.status_code == 502 and 'must return' in shaped.json()['error']['message']


def test_a_plugin_sees_only_its_input(client: TestClient, workspace: dict, monkeypatch: pytest.MonkeyPatch) -> None:
    """
    The plugin's process has none of Phantom's environment, cannot import
    Phantom or the packages installed for it, and gets the report masked under the export policy.
    """

    monkeypatch.setenv('PHANTOM_ACCESS_TOKEN', 'do-not-leak-this-token')

    source = '''
import json, os, sys

def export(request):
    try:
        import app
        phantom = True
    except ImportError:
        phantom = False
    try:
        import httpx
        installed = True
    except ImportError:
        installed = False
    return {"content": json.dumps({"env": dict(os.environ), "phantom": phantom, "installed": installed, "report": request["report"], "redacted": request["redacted"]})}
'''
    installed(client, package(source=source))

    report = create_report(client, template='bug_bounty', title='Leak check')
    call(client, 'PATCH', f'{report_url(report["id"])}/sections/{report["sections"][0]["id"]}', body=f'Authorization: Bearer {JWT}')

    response = client.get(f'{report_url(report["id"])}/export', params={'plugin': 'sample', 'plugin_format': 'csv', 'force': True})
    seen = json.loads(response.text)

    assert response.status_code == 200 and response.headers['x-phantom-redacted'] == 'true'
    assert 'do-not-leak-this-token' not in response.text and 'PHANTOM_ACCESS_TOKEN' not in seen['env']
    assert seen['phantom'] is False and seen['installed'] is False and seen['redacted'] is True
    assert JWT not in response.text and seen['report']['title'] == 'Leak check'


def test_agents_cannot_manage_or_call_plugins(client: TestClient, workspace: dict) -> None:
    """
    Every plugin route is the user's, and a plugin format is refused to
    an agent even with the export grants.
    """

    installed(client, package())
    token, _ = issue_token(client, grants={'reports': ['read', 'export']})
    report = create_report(client, template='bug_bounty')

    assert client.get(API, headers=bearer(token)).status_code == 403
    assert client.post(f'{API}/sample/disable', headers=bearer(token)).status_code == 403
    assert client.get(f'{report_url(report["id"])}/export', params={'plugin': 'sample', 'plugin_format': 'csv', 'force': True}, headers=bearer(token)).status_code == 403


def test_disable_and_uninstall(client: TestClient, workspace: dict) -> None:
    """
    Disabling stops it and keeps the grants; uninstalling removes the row
    and the files.
    """

    installed(client, package())
    folder = client.app.state.container.settings.PLUGINS_DIR / 'sample'

    disabled = client.post(f'{API}/sample/disable').json()

    assert disabled['enabled'] is False and disabled['disabled_reason'] == 'user' and disabled['permissions'][0]['granted']
    assert export(client, workspace).status_code == 409 and folder.is_dir()

    assert client.delete(f'{API}/sample').status_code == 204
    assert client.get(API).json() == [] and not folder.exists()
    assert client.delete(f'{API}/sample').status_code == 404
