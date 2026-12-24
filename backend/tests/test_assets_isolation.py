"""
Note references resolve to assets, and read as missing once deleted.
"""

from fastapi.testclient import TestClient

from tests.annotations_support import API
from tests.assets_support import assets_url, create, detail, scoped_workspace
from tests.comparer_support import call
from tests.notes_support import create as create_note



def test_notes_reference_assets(client: TestClient) -> None:
    """
    `[[asset:id]]` resolves to the asset's value and reads as missing after
    deletion, and the asset lists the note
    among its references.
    """

    scoped_workspace(client, 'A', 'a.test')
    asset = create(client, type='endpoint', value='GET https://api.a.test/users/1')
    body = f'Check [[asset:{asset["id"]}]] and [[asset:{asset["id"]}|the users route]]'

    here = create_note(client, title='Here', body=body)
    backlinks = client.get(f'{API}/notes/backlinks', params={'kind': 'asset', 'id': asset['id']}).json()

    assert here['links'][0]['label'] == 'GET https://api.a.test/users/{id}' and here['links'][0]['exists'] is True
    assert [note['id'] for note in backlinks['notes']] == [here['id']]
    assert detail(client, asset['id'])['links']['notes'] == 1

    call(client, 'DELETE', f'{assets_url()}/{asset["id"]}', 204)

    later = call(client, 'GET', f'{API}/notes/{here["id"]}')

    assert later['links'][0]['exists'] is False and later['body'] == body
