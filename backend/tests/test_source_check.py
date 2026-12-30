"""
A project archive checked for credentials and vulnerable packages: the
credential itself is never kept, other people's code is left out, and
what could not be checked is said.
"""

import io
import json
import zipfile

import pytest

from fastapi.testclient import TestClient

from app.core.findings.formats import source
from tests.annotations_support import seed_flows, target, workspace_url
from tests.test_dependency_check import LOCK, osv
from tests.test_sbom_check import BOM


__all__ = ['osv']

KEY = 'AKIA' + 'Q7RT2MZX9WLB4KPD'

PASSWORD = 'k9Zq-72vXp!Lw4Rt'


def archive(files: dict) -> bytes:
    data = io.BytesIO()

    with zipfile.ZipFile(data, 'w', zipfile.ZIP_DEFLATED) as made:
        for name, text in files.items():
            made.writestr(name, text)

    return data.getvalue()


PROJECT = {
    'app/settings.py':          f"import os\nAWS = '{KEY}'\nDB_PASSWORD = '{PASSWORD}'\nAGAIN = '{KEY}'\nAPI_KEY = os.environ['API_KEY']\nSECRET = 'your-secret-goes-here-1'\n",
    'app/tests/test_app.py':    f"KEY = '{KEY}'\n",
    'app/node_modules/x/i.js':  f"const key = '{KEY}'\n",
    'app/package-lock.json':    LOCK,
    'app/requirements.txt':     'flask>=2\n',
    'app/logo.png':             '\0\0' + KEY,
}


def test_a_project_is_checked(client: TestClient, workspace: dict, osv: dict) -> None:
    host = target(client, '127.0.0.1')['id']
    send = lambda dry: client.post('/api/v1/findings/source', params={'target_id': host, 'dry_run': dry}, files={'file': ('app.zip', archive(PROJECT))})
    preview = send(True).json()

    assert (preview['valid'], preview['created']) == (4, 0)
    assert preview['notes'] == ['4 files checked for secrets, 3 packages from 1 lock file, 0 bills of materials', '1 Python files checked for injection and unsafe calls', 'No exact versions in app/requirements.txt']
    assert client.get('/api/v1/findings').json() == []
    assert send(False).json()['created'] == 4
    assert send(False).json()['created'] == 0

    found = client.get('/api/v1/findings').json()
    secrets = {(item['title'], item['affected_url']): item for item in found if item['cwe_id'] == 'CWE-798'}

    assert {key: item['severity'] for key, item in secrets.items()} == {
        ('Secret in source code: AWS key', 'app/settings.py'): 'high',
        ('Secret in source code', 'app/settings.py'): 'medium',
        ('Secret in source code: AWS key', 'app/tests/test_app.py'): 'info',
    }
    assert secrets['Secret in source code: AWS key', 'app/settings.py']['evidence']['code'] == {'place': 'app/settings.py', 'file': 'app/settings.py', 'line': 2}
    assert 'line 2, 4.' in secrets['Secret in source code: AWS key', 'app/settings.py']['description']
    assert KEY not in json.dumps(found) and PASSWORD not in json.dumps(found) and PASSWORD[:4] not in json.dumps(found)


def test_a_bill_of_materials_in_the_archive_is_matched(client: TestClient, workspace: dict, osv: dict) -> None:
    host = target(client, '127.0.0.1')['id']
    preview = client.post('/api/v1/findings/source', params={'target_id': host}, files={'file': ('app.zip', archive({'app/bom.json': BOM, 'app/main.py': 'x = 1\n'}))}).json()

    assert preview['notes'][0] == '2 files checked for secrets, 3 packages from 0 lock files, 1 bill of materials'
    assert osv['asked'][:2] == [['@scope/ok', 'lodash', 'old'], ['lodash']]


def test_a_routes_notes_compare_the_code_to_what_was_reached(client: TestClient, workspace: dict, osv: dict) -> None:
    host = target(client, '127.0.0.1')['id']
    seed_flows(client, [{'host': '127.0.0.1', 'method': 'GET', 'path': '/users/42'}, {'host': '127.0.0.1', 'method': 'DELETE', 'path': '/gone'}])
    assert client.post(f'{workspace_url()}/assets/sync').status_code == 200

    project = {'app/views.py': "@app.route('/users/<int:id>')\ndef show(id):\n    pass\n\n@app.post('/orders')\ndef create():\n    pass\n"}
    preview = client.post('/api/v1/findings/source', params={'target_id': host, 'dry_run': True}, files={'file': ('app.zip', archive(project))}).json()

    assert preview['notes'][-3:] == [
        '2 routes found in the code, 1 already reached by a scan or the proxy',
        'Not yet reached: POST /orders',
        'Answered but match no route the check found: DELETE /gone',
    ]


def test_an_express_project_is_compared_the_same_way(client: TestClient, workspace: dict, osv: dict) -> None:
    host = target(client, '127.0.0.1')['id']
    seed_flows(client, [{'host': '127.0.0.1', 'method': 'GET', 'path': '/users'}, {'host': '127.0.0.1', 'method': 'DELETE', 'path': '/gone'}])
    assert client.post(f'{workspace_url()}/assets/sync').status_code == 200

    project = {'app/server.js': "const express = require('express');\nconst app = express();\napp.get('/users', listUsers);\napp.post('/orders', createOrder);\n"}
    preview = client.post('/api/v1/findings/source', params={'target_id': host, 'dry_run': True}, files={'file': ('app.zip', archive(project))}).json()

    assert preview['notes'][-3:] == [
        '2 routes found in the code, 1 already reached by a scan or the proxy',
        'Not yet reached: POST /orders',
        'Answered but match no route the check found: DELETE /gone',
    ]


def test_a_weakness_names_the_route_of_its_handler(client: TestClient, workspace: dict, osv: dict) -> None:
    """
    Only when one function of the file can be meant: a helper, an inline
    handler and a name used twice get none.
    """

    host = target(client, '127.0.0.1')['id']
    body = '    db.execute("select " + request.args["q"])\n'
    views = 'from flask import request\n' + ''.join(f'{line}\n{body}\n' for line in (
        "@app.route('/orders/<int:id>')\ndef order(id):",
        "@app.route('/search', methods=['GET', 'POST'])\ndef search():",
        'def helper():',
        "@app.get('/first')\ndef twice():",
        "@app.get('/second')\ndef twice():",
    ))
    server = """const express = require('express');
const app = express();
app.get('/users/:id', show);
app.get('/inline', (req, res) => { db.query('select ' + req.query.q); });
function show(req, res) {
  db.query('select ' + req.query.q);
}
"""
    files = {'file': ('app.zip', archive({'app/views.py': views, 'app/server.js': server}))}

    assert client.post('/api/v1/findings/source', params={'target_id': host, 'dry_run': False}, files=files).status_code in (200, 201)

    found = {row['affected_parameter']: row['evidence']['code'] for row in client.get('/api/v1/findings').json()}
    named = {name: (code.get('route'), code.get('routes')) for name, code in found.items()}

    assert named == {
        'order()':    ({'method': 'GET', 'path': '/orders/{id}'}, None),
        'search()':   (None, [{'method': 'GET', 'path': '/search'}, {'method': 'POST', 'path': '/search'}]),
        'helper()':   (None, None),
        'twice()':    (None, None),
        'show()':     ({'method': 'GET', 'path': '/users/{id}'}, None),
        'a function': (None, None),
    }


def test_a_reached_weakness_becomes_an_objective_of_a_plan(client: TestClient, workspace: dict, osv: dict) -> None:
    """
    From the archive to the plan: only a function whose route was really
    reached gives something to confirm, at that address and without the
    function's name as a parameter.
    """

    host = target(client, '127.0.0.1')['id']
    deep = 'shop-main/services/storefront/application/controllers/customers/orders/history_views.py'
    views = 'from flask import request\n' + ''.join(f'{line}\n    db.execute("select " + request.args["q"])\n\n' for line in (
        "@app.route('/orders/<int:id>', methods=['PUT', 'GET'])\ndef order(id):", "@app.get('/quiet')\ndef quiet():", 'def helper():',
    ))
    files = {'file': ('app.zip', archive({deep: views}))}

    client.post('/api/v1/findings/source', params={'target_id': host, 'dry_run': False}, files=files).raise_for_status()

    commit = lambda: client.post('/api/v1/operation-plans/from-findings', json={'target_id': host})

    assert commit().status_code == 422, 'nothing was reached, so there is nothing to confirm'

    seed_flows(client, [{'host': '127.0.0.1', 'scheme': 'http', 'port': 8081, 'method': 'GET', 'path': '/orders/42', 'query': 'q=1'}])
    created = commit()

    assert created.status_code == 201, created.text

    [objective] = created.json()['objectives']
    [fact] = objective['produces_fact_ids']

    assert objective['title'].endswith(' at http://127.0.0.1:8081/orders/42')
    assert fact.startswith('sink:') and fact.endswith('/orders/history_views.py:4') and len(fact) == 80
    assert created.json()['ready'] == [objective['key']]


def test_no_route_note_is_said_when_the_code_holds_no_recognised_route(client: TestClient, workspace: dict, osv: dict) -> None:
    host = target(client, '127.0.0.1')['id']
    seed_flows(client, [{'host': '127.0.0.1', 'method': 'GET', 'path': '/x'}])
    assert client.post(f'{workspace_url()}/assets/sync').status_code == 200

    preview = client.post('/api/v1/findings/source', params={'target_id': host, 'dry_run': True}, files={'file': ('app.zip', archive({'app/x.py': 'x = 1\n'}))}).json()

    assert not any('route' in note for note in preview['notes'])


def test_an_archive_that_cannot_be_checked_is_refused(client: TestClient, workspace: dict, osv: dict, monkeypatch: pytest.MonkeyPatch) -> None:
    host = target(client, '127.0.0.1')['id']
    send = lambda data: client.post('/api/v1/findings/source', params={'target_id': host}, files={'file': ('a.zip', data)})

    assert send(b'not a zip').status_code == 422
    assert send(archive({'logo.png': '\0'})).status_code == 422

    monkeypatch.setattr(source, 'MAX_TEXT', 10)

    assert send(archive({'a.py': 'x = 1', 'big.py': 'y' * 11})).json()['notes'][-1] == '1 files were too large or unreadable and were not checked'

    monkeypatch.setattr(source, 'MAX_TOTAL', 6)

    assert send(archive({'a.py': 'x = 1', 'b.py': 'y = 2'})).status_code == 422
