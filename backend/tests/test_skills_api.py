"""
Skill registry REST tests: the seeded built-in collection, discovery and
categories, create and save with versions, diff and restore, built-in
skills read-only and copied, switches and the
user-only guard.
"""

from fastapi.testclient import TestClient

from tests.agent_support import bearer, default_token
from tests.skills_support import BUILTINS, create, skill_md, skills_path


def test_builtin_skills_are_seeded_read_only(client: TestClient) -> None:
    """
    The shipped collection is in the library at startup, read-only, with
    its categories counted.
    """

    page = client.get('/api/v1/skills').json()
    categories = {item['id']: item['count'] for item in client.get('/api/v1/skills/categories').json()}
    detail = client.get('/api/v1/skills/finding-validation').json()

    assert {item['id'] for item in page['items']} == BUILTINS and page['total'] == len(BUILTINS)
    assert all(item['read_only'] and item['scope'] == 'builtin' and item['origin'] == 'builtin' for item in page['items'])
    assert categories['finding-validation'] == 1 and categories['custom'] == 0
    assert detail['checklist'][0]['id'] == 'baseline' and detail['section_bodies'][0]['tokens'] > 0
    assert detail['checks']['dependencies'] == [] and detail['checks']['missing_grants'] == []
    assert detail['references'] == [{'kind': 'skill', 'id': 'severity-assessment', 'label': 'Severity assessment', 'exists': True, 'visible': True}]


def test_search_and_filters(client: TestClient) -> None:
    """
    Search matches every word; category, scope and switch filters apply.
    """

    create(client, skill_md())

    def ids(**query) -> set:
        """
        Ids of a filtered listing.
        """

        return {item['id'] for item in client.get('/api/v1/skills', params=query).json()['items']}

    assert ids(q='validation finding') == {'finding-validation'}
    assert ids(category='custom') == {'login-review'}
    assert ids(scope='global') == {'login-review'}
    assert ids(q='nothing-like-this') == set()


def test_versions_diff_and_restore(client: TestClient) -> None:
    """
    Every change is a new version; unchanged content adds none; a lower
    version is refused; diff names the changes; restore copies forward.
    """

    first = create(client, skill_md())
    path = f'{skills_path()}/login-review'

    saved = client.put(path, json={'markdown': skill_md(body='Second body.').replace('version: 1.0.0\n', '')}).json()
    same = client.put(path, json={'markdown': skill_md(body='Second body.', version='1.0.1')}).json()
    lower = client.put(path, json={'markdown': skill_md(body='Third body.', version='1.0.0')})
    major = client.put(path, json={'markdown': skill_md(body='Third body.', version='2.0.0', checklist=['other'])}).json()

    history = client.get(f'{path}/versions').json()
    diff = client.get(f'{path}/diff', params={'from': 1, 'to': 3}).json()
    old = client.get(f'{path}/versions/1').json()
    restored = client.post(f'{path}/versions/1/restore').json()

    assert first['version'] == '1.0.0' and first['number'] == 1 and first['version_count'] == 1
    assert saved['version'] == '1.0.1' and saved['number'] == 2 and same['number'] == 2
    assert lower.status_code == 409 and lower.json()['error']['details']['current'] == '1.0.1'
    assert major['number'] == 3 and [item['number'] for item in history] == [3, 2, 1] and history[0]['current']
    assert set(diff['changed']) == {'version', 'instructions', 'checklist'} and '-Second body.' not in diff['diff'] and '+Third body.' in diff['diff']
    assert old['markdown'].startswith('---\nid: login-review') and old['document']['instructions'].endswith('cookie before and after login.')
    assert restored['number'] == 4 and restored['version'] == '2.0.1' and restored['instructions'] == first['instructions']
    assert client.get(f'{path}/versions').json()[0]['restored_from'] == 1


def test_checklist_changes_without_a_major_version_warn(client: TestClient) -> None:
    """
    Removing a check in a minor version is saved with a warning.
    """

    create(client, skill_md(checklist=['cookie', 'expiry']))

    report = client.post('/api/v1/skills/validate', json={'markdown': skill_md(version='1.1.0', checklist=['cookie'])}).json()

    assert report['valid'] and 'checklist_changed' in [item['code'] for item in report['warnings']]
    assert client.get(f'{skills_path()}/login-review').json()['number'] == 1

    response = client.put(f'{skills_path()}/login-review', json={'markdown': skill_md(version='1.1.0', checklist=['cookie'])})

    assert response.status_code == 200 and response.json()['number'] == 2
    assert [item['field'] for item in response.json()['warnings']] == ['checklist:expiry']


def test_builtin_skills_are_copied_not_changed(client: TestClient) -> None:
    """
    Built-in skills refuse edits and deletes; a copy shadows them and
    keeps the license and author, and the built-in stays readable.
    """

    edited = client.put(f'{skills_path()}/finding-validation', json={'markdown': skill_md(id='finding-validation')})
    deleted = client.delete(f'{skills_path()}/finding-validation')
    copied = client.post(f'{skills_path()}/finding-validation/copy', json={})
    again = client.post(f'{skills_path()}/finding-validation/copy', json={})
    visible = client.get(f'{skills_path()}/finding-validation').json()
    builtin = client.get(f'{skills_path()}/finding-validation', params={'scope': 'builtin'}).json()

    assert edited.status_code == 409 and edited.json()['error']['code'] == 'invalid_state'
    assert deleted.status_code == 409
    assert copied.status_code == 201 and copied.json()['scope'] == 'global' and copied.json()['origin'] == 'user'
    assert copied.json()['provenance']['license'] == builtin['provenance']['license'] and 'Copied from the builtin' in copied.json()['provenance']['changes']
    assert again.status_code == 409
    assert visible['scope'] == 'global' and visible['shadows'] == ['builtin'] and builtin['read_only']

    saved = client.put(f'{skills_path()}/finding-validation', json={'markdown': client.get(f'{skills_path()}/finding-validation/export').text.replace('version: 1.0.0', 'version: 1.1.0')})

    assert saved.status_code == 200 and saved.json()['number'] == 2
    assert client.delete(f'{skills_path()}/finding-validation').status_code == 204
    assert client.get(f'{skills_path()}/finding-validation').json()['scope'] == 'builtin'


def test_a_skill_is_switched_off_and_on(client: TestClient) -> None:
    """
    The switch applies everywhere and filters the list.
    """

    off = client.post(f'{skills_path()}/severity-assessment/disable').json()
    listed = {item['id']: item['enabled'] for item in client.get(skills_path()).json()['items']}

    assert off['enabled'] is False
    assert listed['severity-assessment'] is False and listed['finding-validation'] is True
    assert client.get(skills_path(), params={'enabled': 'false'}).json()['items'][0]['id'] == 'severity-assessment'
    assert client.post(f'{skills_path()}/severity-assessment/enable').json()['enabled'] is True


def test_changes_through_an_agent_transport_are_refused(client: TestClient) -> None:
    """
    Creating, saving, enabling, importing, copying and restoring refuse
    requests with Authorization or MCP headers, and an agent token reads nothing here either.
    """

    headers = bearer(default_token(client))
    text = skill_md()

    refused = [
        client.post(skills_path(), json={'markdown': text}, headers=headers),
        client.post(f'{skills_path()}/import', json={'markdown': text}, headers=headers),
        client.post(f'{skills_path()}/finding-validation/disable', headers=headers),
        client.post(f'{skills_path()}/finding-validation/copy', json={}, headers=headers),
        client.put(f'{skills_path()}/login-review', json={'markdown': text}, headers=headers),
        client.delete(f'{skills_path()}/login-review', headers=headers),
        client.post(f'{skills_path()}/login-review/versions/1/restore', headers=headers),
    ]

    assert all(item.status_code == 403 for item in refused), [item.status_code for item in refused]
    assert client.get(skills_path(), headers=headers).status_code == 403
    assert client.get(skills_path()).json()['total'] == len(BUILTINS)
