"""
Comparisons stay inside their workspace: other workspace' comparisons are not
found, their flows cannot be placed, and deleting a workspace removes its
comparisons.
"""

from fastapi.testclient import TestClient

from tests.annotations_support import API, scoped_workspace
from tests.comparer_support import call, comparisons_url, save
from tests.notes_support import create as create_note


def test_notes_reference_comparisons(client: TestClient) -> None:
    """
    `[[comparison:id]]` resolves to the saved title (or the working
    comparison) and reads as missing after deletion.
    """

    scoped_workspace(client)
    saved = save(client, title='Status flip')
    working = call(client, 'PUT', f'{comparisons_url()}/working', options={'view': 'unified'})
    body = f'[[comparison:{saved["id"]}]] [[comparison:{working["id"]}]]'

    here = create_note(client, title='Here', body=body)

    call(client, 'DELETE', f'{comparisons_url()}/{saved["id"]}', 204)

    later = call(client, 'GET', f'{API}/notes/{here["id"]}')

    assert [(link['label'], link['exists']) for link in here['links']] == [('Status flip', True), ('Working comparison', True)]
    assert [link['exists'] for link in later['links']] == [False, True]
