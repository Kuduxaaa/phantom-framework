"""
Scan defaults: saved by the user, used by the form and by scans started
without a `config`; a scan that sends its own `config` keeps it; the
defaults never carry a session account.
"""

from fastapi.testclient import TestClient


def test_defaults_apply_only_when_no_config_is_sent(client: TestClient, workspace: dict) -> None:
    built_in = client.get('/api/v1/scan-defaults').json()

    assert built_in['engines'] == ['crawler', 'reflection', 'headers', 'injection', 'nosqli', 'redirect', 'traversal', 'ssti', 'cmdi', 'phpi', 'xpathi', 'xxe', 'ssrf', 'signature']
    assert built_in['http']['follow_redirects'] is True and built_in['http']['record_history'] is True

    saved = client.put('/api/v1/scan-defaults', json={
        'engines':    ['crawler'],
        'crawl':      {'depth': 1, 'max_pages': 7},
        'signatures': {'severities': ['high']},
        'http':       {'concurrency': 3, 'timeout': 9, 'session_profile_id': 42},
    })

    assert saved.status_code == 200, saved.text
    assert saved.json()['http']['session_profile_id'] is None
    assert client.get('/api/v1/scan-defaults').json()['crawl']['max_pages'] == 7

    target = client.post('/api/v1/scans'.replace('/scans', '/targets'), json={'identifier': '127.0.0.1'}).json()
    plain = client.post('/api/v1/scans', json={'target_id': target['id'], 'url': 'http://127.0.0.1:9/'}).json()

    assert plain['config']['engines'] == ['crawler']
    assert plain['config']['crawl']['max_pages'] == 7
    assert plain['config']['http']['concurrency'] == 3

    own = client.post('/api/v1/scans', json={'target_id': target['id'], 'url': 'http://127.0.0.1:9/', 'config': {'engines': ['signature']}}).json()

    assert own['config']['engines'] == ['signature']
    assert own['config']['crawl']['max_pages'] == 100


def test_agents_cannot_change_defaults(client: TestClient) -> None:
    refused = client.put('/api/v1/scan-defaults', json={}, headers={'Authorization': 'Bearer phx_agent'})

    assert refused.status_code in (401, 403)
