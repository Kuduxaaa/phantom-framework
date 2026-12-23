"""
A tab's send history: every send keeps the request revision it sent
while the captured flow stays untouched; pages, notes, restore, pruning
past the bound, and what happens when history flows are deleted,
pruned or cleared.
"""

import pytest

from fastapi.testclient import TestClient

from app.services.repeater import send_service
from tests.intruder_support import target_server
from tests.repeater_support import API, create, patch, raw, sends, stored_sends, stored_tab, tabs_url, target_tab, verb
from tests.test_intruder_api import seed_flow


def test_edits_become_revisions_and_the_original_stays(client: TestClient, vault: dict) -> None:
    """
    Editing and sending again records a new revision; the flow the tab
    came from is never changed; a revision can be restored as the draft
    and its note set.
    """

    flow_id = seed_flow(client, vault['id'])
    original = client.get(f'{API}/vaults/{vault["id"]}/flows/{flow_id}').json()

    with target_server() as target:
        tab = create(client, vault['id'], flow_id=flow_id, scheme='http', host='127.0.0.1', port=target.port)
        first = verb(client, vault['id'], tab['id'], 'send', raw=tab['raw'].replace('Host', 'X-Host').replace('/v1/login', '/v1/a'))['send']
        patch(client, vault['id'], tab['id'], raw=raw('/v1/b', 'PUT', body='{"n": 2}'))
        second = verb(client, vault['id'], tab['id'], 'send')['send']

    after = client.get(f'{API}/vaults/{vault["id"]}/flows/{flow_id}').json()
    page = sends(client, vault['id'], tab['id'])

    assert after == original
    assert [item['id'] for item in page['items']] == [second['id'], first['id']] and page['next_before_id'] is None
    assert 'raw' not in page['items'][0]
    assert first['url'].endswith('/v1/a?next=/§home') and second['method'] == 'PUT'

    detail = client.get(f'{tabs_url(vault["id"])}/{tab["id"]}/sends/{first["id"]}').json()
    noted = client.patch(f'{tabs_url(vault["id"])}/{tab["id"]}/sends/{first["id"]}', json={'note': 'baseline'}).json()
    restored = client.post(f'{tabs_url(vault["id"])}/{tab["id"]}/sends/{first["id"]}/restore').json()

    assert detail['raw'] == first['raw'] and detail['raw'] != second['raw']
    assert noted['note'] == 'baseline' and sends(client, vault['id'], tab['id'])['items'][1]['note'] == 'baseline'
    assert restored['raw'] == first['raw'] and restored['port'] == target.port
    assert client.get(f'{tabs_url(vault["id"])}/{tab["id"]}/sends/999999').status_code == 404


def test_a_page_names_what_each_send_changed(client: TestClient, vault: dict) -> None:
    """
    Each send says what differs from the one before it, by name only,
    also across a page boundary; the first send of a tab has no earlier.
    """

    head = 'Host: 127.0.0.1\r\nCookie: sid=one\r\nContent-Type: application/json'

    with target_server() as target:
        tab = target_tab(client, vault['id'], target)

        for text in (
            f'POST /orders?id=1 HTTP/1.1\r\n{head}\r\n\r\n{{"price": 1, "sku": "a"}}',
            f'POST /orders?id=2 HTTP/1.1\r\n{head.replace("one", "secret-two")}\r\nX-Role: admin\r\n\r\n{{"price": 0, "sku": "a"}}',
            f'POST /orders?id=2 HTTP/1.1\r\n{head.replace("one", "secret-two")}\r\nX-Role: admin\r\n\r\n{{"price": 0, "sku": "a"}}',
        ):
            verb(client, vault['id'], tab['id'], 'send', raw=text)

    page = sends(client, vault['id'], tab['id'], limit=2)
    rest = sends(client, vault['id'], tab['id'], limit=2, before_id=page['next_before_id'])

    assert [item['changes'] for item in page['items']] == [[], ['?id', 'Cookie', '+X-Role', 'body.price']]
    assert [item['changes'] for item in rest['items']] == [None]
    assert 'secret-two' not in str(page)


def test_keyset_pages(client: TestClient, vault: dict) -> None:
    """
    Pages run newest first and end with a null cursor.
    """

    with target_server() as target:
        tab = target_tab(client, vault['id'], target)
        sent = [verb(client, vault['id'], tab['id'], 'send')['send']['id'] for _ in range(5)]

    first = sends(client, vault['id'], tab['id'], limit=2)
    second = sends(client, vault['id'], tab['id'], limit=2, before_id=first['next_before_id'])
    third = sends(client, vault['id'], tab['id'], limit=2, before_id=second['next_before_id'])

    assert [item['id'] for item in first['items'] + second['items'] + third['items']] == sent[::-1]
    assert third['next_before_id'] is None
    assert client.get(f'{tabs_url(vault["id"])}/{tab["id"]}/sends', params={'limit': 201}).status_code == 422


def test_old_sends_are_pruned_and_their_flows_kept(client: TestClient, vault: dict, monkeypatch: pytest.MonkeyPatch) -> None:
    """
    Past the per-tab bound the oldest sends go; the flows they recorded
    stay in history.
    """

    monkeypatch.setattr(send_service, 'MAX_SENDS_PER_TAB', 3)

    with target_server() as target:
        tab = target_tab(client, vault['id'], target)
        sent = [verb(client, vault['id'], tab['id'], 'send')['send'] for _ in range(5)]

    kept = [send.id for send in stored_sends(client, tab['id'])]
    history = client.get(f'{API}/vaults/{vault["id"]}/flows').json()

    assert kept == [send['id'] for send in sent[2:]]
    assert len(history) == 5
    assert client.get(f'{tabs_url(vault["id"])}/{tab["id"]}').json()['send_count'] == 3


def test_deleting_pruning_and_clearing_flows_keeps_sends(client: TestClient, vault: dict) -> None:
    """
    Flow delete, a retention prune and clearing the history drop only the
    references of tabs and sends; their request text stays.
    """

    source = seed_flow(client, vault['id'])

    with target_server() as target:
        tab = create(client, vault['id'], flow_id=source, scheme='http', host='127.0.0.1', port=target.port)
        sent = [verb(client, vault['id'], tab['id'], 'send')['send'] for _ in range(3)]

    deleted = client.post(f'{API}/vaults/{vault["id"]}/flows/delete', json={'ids': [source, sent[0]['flow_id']]})

    assert deleted.status_code == 200 and deleted.json()['deleted'] == 2
    assert stored_tab(client, tab['id']).source_flow_id is None
    assert [send.flow_id for send in stored_sends(client, tab['id'])] == [None, sent[1]['flow_id'], sent[2]['flow_id']]

    pruned = client.post(f'{API}/vaults/{vault["id"]}/flows/prune', json={'limits': {'max_flows': 1}})

    assert pruned.status_code == 200 and pruned.json()['deleted'] == 1
    assert [send.flow_id for send in stored_sends(client, tab['id'])] == [None, None, sent[2]['flow_id']]

    assert client.delete(f'{API}/vaults/{vault["id"]}/flows').status_code == 200

    rows = stored_sends(client, tab['id'])

    assert [send.flow_id for send in rows] == [None, None, None]
    assert all(send.raw == tab['raw'] for send in rows) and stored_tab(client, tab['id']).raw == tab['raw']
    assert client.get(f'{tabs_url(vault["id"])}/{tab["id"]}/sends/{sent[0]["id"]}').json()['status_code'] == 200


def test_deleting_a_tab_or_vault_removes_its_sends(client: TestClient, vault: dict) -> None:
    """
    Sends go with their tab, tabs with their vault; flows stay with the
    vault's history until the vault goes.
    """

    with target_server() as target:
        first = target_tab(client, vault['id'], target)
        second = target_tab(client, vault['id'], target)
        verb(client, vault['id'], first['id'], 'send')
        verb(client, vault['id'], second['id'], 'send')

    assert client.delete(f'{tabs_url(vault["id"])}/{first["id"]}').status_code == 204
    assert [send.tab_id for send in stored_sends(client)] == [second['id']]
    assert len(client.get(f'{API}/vaults/{vault["id"]}/flows').json()) == 2

    assert client.delete(f'{API}/vaults/{vault["id"]}').status_code in (200, 204)
    assert stored_sends(client) == [] and stored_tab(client, second['id']) is None
