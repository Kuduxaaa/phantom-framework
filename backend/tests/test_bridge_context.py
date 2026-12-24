"""
Workspace Context Service: the WebSocket context op (schema, versions,
size bounds), the view an agent receives (grants, workspace, redaction,
sharing switch, untrusted marking, navigation history) and persistence.
"""

import pytest

from fastapi.testclient import TestClient
from pydantic import ValidationError

from app.core.bridge.context_schema import ContextOp
from app.core.bridge.context_view import shape_view
from app.runtime.workspace_context import ContextStore
from tests.bridge_support import BRIDGE, connect, conversation


JWT = 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhbGljZSJ9.c2lnbmF0dXJlLXZhbHVlLWhlcmU'


def history_context() -> dict:
    """
    What History publishes: filters, visible rows, a selection with text.
    """

    return {
        'module':    'proxy',
        'page':      'proxy/history',
        'open':      [{'kind': 'flow', 'id': 812}, {'kind': 'note', 'id': 4}],
        'selection': {
            'refs': [{'kind': 'flow', 'id': 812}, {'kind': 'flow', 'id': 813}],
            'text': {'text': f'Authorization: Bearer {JWT}', 'source': {'kind': 'flow', 'id': 812}, 'range': {'start': 0, 'end': 90}},
        },
        'visible':   {'items': [{'kind': 'flow', 'id': 812, 'summary': {'method': 'GET', 'host': 'api.example.com', 'path': f'/u?token={JWT}', 'status': 200}}], 'total': 730},
        'filters':   {'host': 'api.example.com', 'method': ['GET', 'POST']},
        'state':     {'tab': 'response'},
    }


def publish(socket, seen: list = None, **message) -> dict:
    """
    Send a context message and return the reply; other messages received
    meanwhile are added to `seen`.
    """

    socket.send_json({'op': 'context', **message})

    while (reply := socket.receive_json())['type'] not in ('context.ack', 'context.resync', 'context.error'):
        if seen is not None:
            seen.append(reply)

    return reply


def test_context_schema_is_bounded() -> None:
    """
    Exactly one of patch and replace, known parts, known reference kinds,
    bounded lists, summaries and windows.
    """

    base = {'op': 'context', 'window': 'w1', 'version': 1}

    with pytest.raises(ValidationError):
        ContextOp.model_validate({**base, 'patch': {}, 'replace': {}})

    with pytest.raises(ValidationError):
        ContextOp.model_validate({**base, 'patch': {'secrets': 1}})

    with pytest.raises(ValidationError):
        ContextOp.model_validate({**base, 'replace': {'open': [{'kind': 'password', 'id': 1}]}})

    with pytest.raises(ValidationError):
        ContextOp.model_validate({**base, 'replace': {'open': [{'kind': 'flow', 'id': index} for index in range(21)]}})

    with pytest.raises(ValidationError):
        ContextOp.model_validate({**base, 'replace': {'visible': {'items': [{'kind': 'flow', 'id': 1, 'summary': {'body': 'x' * 201}}]}}})

    with pytest.raises(ValidationError):
        ContextOp.model_validate({**base, 'replace': {'filters': {'nested': {'a': 1}}}})

    with pytest.raises(ValidationError):
        ContextOp.model_validate({**base, 'window': 'bad window!', 'replace': {}})

    with pytest.raises(ValidationError):
        ContextOp.model_validate({**base, 'replace': {'selection': {'text': {'text': 'x' * 4001, 'source': {'kind': 'note', 'id': 1}}}}})

    assert ContextOp.model_validate({**base, 'replace': history_context()}).replace.visible.total == 730


def test_versions_patches_and_total_size() -> None:
    """
    Patches apply on the version just before them; stale versions are
    ignored; a gap asks for a replacement; the merged context is capped;
    navigation keeps the previous page.
    """

    store = ContextStore()
    op = lambda version, **change: ContextOp.model_validate({'op': 'context', 'window': 'w', 'version': version, **change})

    assert store.apply(op(1, patch={'module': 'notes'}))[0] == 'resync'
    assert store.apply(op(1, replace=history_context()))[0] == 'ok'
    assert store.apply(op(1, patch={'module': 'notes'}))[0] == 'stale'
    assert store.apply(op(3, patch={'module': 'notes'}))[0] == 'resync'

    outcome, entry = store.apply(op(2, patch={'module': 'notes', 'page': 'notes', 'open': [{'kind': 'note', 'id': 4}], 'selection': None}))

    assert outcome == 'ok' and entry.context.get('selection') is None and entry.context['filters'] == {'host': 'api.example.com', 'method': ['GET', 'POST']}
    assert entry.context['previous'] == {
        'module': 'proxy', 'page': 'proxy/history',
        'open': [{'kind': 'flow', 'id': 812}, {'kind': 'note', 'id': 4}],
        'refs': [{'kind': 'flow', 'id': 812}, {'kind': 'flow', 'id': 813}],
    }

    huge = {'visible': {'items': [{'kind': 'flow', 'id': index, 'summary': {f'k{key}': 'v' * 200 for key in range(8)}} for index in range(50)]}}

    with pytest.raises(Exception) as raised:
        store.apply(op(3, patch=huge))

    assert getattr(raised.value, 'code', None) == 'invalid_value'


def test_view_filters_by_grants_and_redacts() -> None:
    """
    An agent without http_evidence sees no flows, no History rows or
    filters and no text selected in a flow; credentials are masked in
    what it does see; the user sees all.
    """

    from app.core.agents.permissions import GrantSet
    from app.core.agents.principal import Principal, PrincipalKind

    stored = {**history_context(), 'previous': None}
    notes_only = Principal(PrincipalKind.AGENT, grants=GrantSet.parse({'notes': ['read'], 'bridge': ['read']}), agent_id=7)
    evidence = Principal(PrincipalKind.AGENT, grants=GrantSet.parse({'http_evidence': ['read'], 'bridge': ['read']}), agent_id=8)

    limited = shape_view(stored, notes_only, False)

    assert limited['open'] == [{'kind': 'note', 'id': 4}] and limited['selection'] == {'refs': []}
    assert limited['visible'] is None and limited['filters'] == {} and limited['state'] == {}

    seen = shape_view(stored, evidence, False)

    assert JWT not in seen['selection']['text']['text'] and '••••' in seen['selection']['text']['text']
    assert JWT not in seen['visible']['items'][0]['summary']['path'] and seen['visible']['items'][0]['summary']['host'] == 'api.example.com'
    assert seen['open'] == [{'kind': 'flow', 'id': 812}]

    assert JWT in shape_view(stored, None, True)['selection']['text']['text']


def test_websocket_context_and_agent_view(client: TestClient) -> None:
    """
    The interface publishes over its WebSocket; an agent with a sharing
    conversation reads the filtered, redacted, untrusted view; pausing
    sharing (or having no conversation) gives none; the UI gets
    context.updated.
    """
    sharing = connect(client, 'sharing', grants={'bridge': ['read', 'create'], 'http_evidence': ['read']})
    lonely = connect(client, 'lonely')
    chat = conversation(client, sharing)

    with client.websocket_connect('/api/v1/ws') as socket:
        socket.receive_json()
        socket.send_json({'op': 'subscribe'})

        seen: list = []
        replaced = publish(socket, seen, window='w-main', version=1, replace=history_context())
        patched = publish(socket, seen, window='w-main', version=2, patch={'state': {'tab': 'request'}})
        gap = publish(socket, seen, window='w-main', version=9, patch={'state': {}})
        invalid = publish(socket, seen, window='w-main', version=10, replace={'open': [{'kind': 'bogus', 'id': 1}]})

        while not any(item['type'] == 'context.updated' for item in seen):
            seen.append(socket.receive_json())

        event = next(item for item in seen if item['type'] == 'context.updated')

    assert replaced['data'] == {'status': 'ok', 'window': 'w-main', 'version': 1}
    assert patched['data']['status'] == 'ok' and gap['type'] == 'context.resync'
    assert invalid['type'] == 'context.error' and invalid['data']['code'] == 'invalid_value'
    assert event['data']['window'] == 'w-main' and 'selection' not in event['data']

    view = client.get(f'{BRIDGE}/context', headers=sharing.headers).json()

    assert view['shared'] is True and view['untrusted'] is True and view['redacted'] is True and 'untrusted data' in view['notice']
    assert view['window'] == 'w-main' and view['version'] == 2 and view['context']['state'] == {'tab': 'request'}
    assert JWT not in str(view['context']) and view['context']['open'] == [{'kind': 'flow', 'id': 812}]

    user = client.get(f'{BRIDGE}/context', params={'window': 'w-main'}).json()

    assert JWT in str(user['context']) and user['redacted'] is False

    nobody = client.get(f'{BRIDGE}/context', headers=lonely.headers).json()

    assert nobody['shared'] is False and nobody['context'] is None

    client.patch(f'{BRIDGE}/conversations/{chat["id"]}', json={'share_context': False})

    paused = client.get(f'{BRIDGE}/context', headers=sharing.headers).json()
    named = client.get(f'{BRIDGE}/context', params={'conversation_id': chat['id']}, headers=sharing.headers).json()

    assert paused['shared'] is False and paused['context'] is None and named['shared'] is False


def test_last_context_per_workspace_is_persisted(client: TestClient) -> None:
    """
    The flush writes the last context of each workspace; after the in-memory
    windows are gone (a restart) the view falls back to it.
    """
    agent = connect(client)

    conversation(client, agent)

    with client.websocket_connect('/api/v1/ws') as socket:
        socket.receive_json()
        publish(socket, window='w-1', version=1, replace={'module': 'notes', 'page': 'notes', 'open': [{'kind': 'note', 'id': 3}]})

    container = client.app.state.container

    assert client.portal.call(container.bridge.flush) == 1

    container.bridge.state.contexts.forget('w-1')

    restored = client.get(f'{BRIDGE}/context', headers=agent.headers).json()

    assert restored['window'] == 'w-1' and restored['context']['open'] == [{'kind': 'note', 'id': 3}]
    assert client.portal.call(container.bridge.flush) == 0
