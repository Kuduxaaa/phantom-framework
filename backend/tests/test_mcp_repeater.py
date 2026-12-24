"""
The Repeater MCP tools: an agent opens a tab from a captured request,
reads it redacted, edits and sends it with the stored credential put
back, and never sends a placeholder or reaches the workstation itself.
"""

import json

from fastapi.testclient import TestClient

from app.core.redaction import redact_text
from app.models import FlowSource, ProxyFlow
from tests.intruder_support import target_server
from tests.repeater_support import create, raw, stored_sends, stored_tab
from tests.test_mcp import tool, tool_error
from tests.websocket_support import TOKEN


def seed_flow(client: TestClient, port: int) -> int:
    """
    Store a captured GET to the target carrying a bearer token.
    """

    async def store() -> int:
        """
        Insert it.
        """

        async with client.app.state.container.session_factory() as session:
            flow = ProxyFlow(
                source          = FlowSource.PROXY,
                method          = 'GET',
                scheme          = 'http',
                host            = '127.0.0.1',
                port            = port,
                path            = '/account',
                http_version    = 'HTTP/1.1',
                request_headers = [['Host', '127.0.0.1'], ['Authorization', f'Bearer {TOKEN}']],
                in_scope        = True,
            )

            session.add(flow)
            await session.commit()

            return flow.id

    return client.portal.call(store)


def test_agent_edits_and_sends_with_credentials_restored(client: TestClient, workspace: dict) -> None:
    """
    Everything the agent reads is masked; an edit of the masked draft is
    stored and sent with the real credential; tabs and sends record the
    agent.
    """

    with target_server() as target:
        flow_id = seed_flow(client, target.port)

        created = tool(client, 'repeater_tab_create', flow_id=flow_id, name='acct')
        fetched = tool(client, 'repeater_tab_get', tab_id=created['id'])
        denied = tool_error(client, 'repeater_tab_get', tab_id=created['id'], reveal_secrets=True)

        edited = fetched['raw'].replace('/account', '/account/edited')
        updated = tool(client, 'repeater_tab_update', tab_id=created['id'], raw=edited, timeout=5)
        stored = stored_tab(client, created['id'])

        result = tool(client, 'repeater_send', tab_id=created['id'], max_body_chars=50)
        resent = tool(client, 'repeater_send', tab_id=created['id'], raw=edited.replace('edited', 'again'))
        page = tool(client, 'repeater_sends_list', tab_id=created['id'])
        detail = tool(client, 'repeater_send_get', tab_id=created['id'], send_id=result['send']['id'])
        listed = tool(client, 'repeater_tab_list')

        sent = [(item['path'], dict(item['headers']).get('Authorization')) for item in target.received]

    outputs = json.dumps([created, fetched, updated, result, resent, page, detail, listed])

    assert TOKEN not in outputs and 'Authorization: Bearer ••••' in fetched['raw']
    assert created['actor'] == 'agent' and created['redacted'] is True and created['source_flow_id'] == flow_id
    assert denied['code'] == 'permission_denied'
    assert TOKEN in stored.raw and '/account/edited' in stored.raw and stored.timeout == 5
    assert sent == [('/account/edited', f'Bearer {TOKEN}'), ('/account/again', f'Bearer {TOKEN}')]
    assert result['send']['status'] == 'completed' and result['send']['actor'] == 'agent' and result['redacted'] is True
    assert result['flow']['source'] == 'replay' and result['flow']['response_body']['clipped'] is True
    assert [item['id'] for item in page['items']] == [resent['send']['id'], result['send']['id']]
    assert 'Bearer ••••' in detail['raw'] and listed['tabs'][0]['last_send']['id'] == resent['send']['id']
    assert all(send.actor == 'agent' and TOKEN in send.raw for send in stored_sends(client, created['id']))


def test_agent_placeholders_scope_and_workstation_guard(client: TestClient, workspace: dict) -> None:
    """
    A placeholder that cannot be restored is refused; out-of-scope and
    workstation destinations are refused before sending; close and reopen
    go through repeater_tab_update.
    """

    masked = redact_text(f'Authorization: Bearer {TOKEN}')

    with target_server() as target:
        user_tab = create(client, raw=raw('/x'), scheme='http', host='127.0.0.1', port=target.port)

        fresh = tool_error(client, 'repeater_tab_create', raw=raw('/x', headers=[masked]))
        foreign = tool_error(client, 'repeater_tab_update', tab_id=user_tab['id'], raw=raw('/x', headers=[masked]))
        sending = tool_error(client, 'repeater_send', tab_id=user_tab['id'], raw=raw('/x', headers=[masked]))

        guard = tool(client, 'repeater_tab_create', raw=raw('/api/v1/settings/redaction', 'PUT'), scheme='http', host='127.0.0.1', port=target.port)
        dotted = tool(client, 'repeater_tab_create', raw=raw('/x/../api/v1/mcp'), scheme='http', host='127.0.0.1', port=target.port)
        outside = tool(client, 'repeater_tab_create', raw=raw('/', host='evil.test'), scheme='http', host='evil.test')

        refused = [
            tool_error(client, 'repeater_send', tab_id=guard['id'])['code'],
            tool_error(client, 'repeater_send', tab_id=dotted['id'])['code'],
            tool_error(client, 'repeater_send', tab_id=outside['id'])['code'],
        ]

        closed = tool(client, 'repeater_tab_update', tab_id=guard['id'], closed=True)
        recent = tool(client, 'repeater_tab_list', closed=True)
        reopened = tool(client, 'repeater_tab_update', tab_id=guard['id'], closed=False)

        received = list(target.received)

    assert [fresh['code'], foreign['code'], sending['code']] == ['invalid_value'] * 3
    assert stored_tab(client, user_tab['id']).raw == raw('/x')
    assert refused == ['permission_denied', 'permission_denied', 'out_of_scope']
    assert received == [] and stored_sends(client) == []
    assert closed['closed_at'] is not None and [tab['id'] for tab in recent['tabs']] == [guard['id']]
    assert reopened['closed_at'] is None
