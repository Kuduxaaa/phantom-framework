"""
Evidence bundles: a ZIP with the finding, its linked requests as HAR,
their captions, attached files listed by digest, and a manifest whose
digests match; credentials are masked under the export policy.
"""

import hashlib
import io
import json
import zipfile

from fastapi.testclient import TestClient

from tests.annotations_support import seed_flows, target, workspace_url


def test_bundle_holds_the_finding_and_its_evidence(client: TestClient, workspace: dict) -> None:
    host = target(client, '127.0.0.1')
    flows = seed_flows(client, [{'host': '127.0.0.1', 'path': '/login?token=ghp_abcdefghijklmnopqrstuvwxyz0123456789'}])
    base = f'{workspace_url()}/findings'
    finding = client.post(base, json={'title': 'Token in URL', 'severity': 'medium', 'target_id': host['id']}).json()

    client.post(f'{base}/{finding["id"]}/requests', json={'flow_id': flows[0], 'note': 'Token leaks in the query'})

    response = client.get(f'{base}/{finding["id"]}/bundle', params={'reveal': False})

    assert response.status_code == 200, response.text
    assert response.headers['x-phantom-redacted'] == 'true'

    archive = zipfile.ZipFile(io.BytesIO(response.content))
    names = set(archive.namelist())

    assert names == {'finding.json', 'evidence.har', 'captions.json', 'files.json', 'manifest.json'}

    manifest = json.loads(archive.read('manifest.json'))

    assert manifest['format'] == 'phantom-evidence-bundle/1' and manifest['requests'] == 1
    assert all(hashlib.sha256(archive.read(name)).hexdigest() == digest for name, digest in manifest['files'].items())

    captions = json.loads(archive.read('captions.json'))

    assert captions[0]['caption'] == 'Token leaks in the query'
    assert 'ghp_abcdefghijklmnopqrstuvwxyz0123456789' not in archive.read('evidence.har').decode()
    assert json.loads(archive.read('finding.json'))['title'] == 'Token in URL'
