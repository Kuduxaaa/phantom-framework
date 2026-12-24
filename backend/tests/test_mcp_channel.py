"""
Phantom's channel for Claude Code (`app.mcp.channel`) against a real
Phantom: the capability declaration and instructions, the push of the
user's messages (and only theirs), the reply tool, Phantom's relayed
tools, the handshake-only protocol, and the MCP switch reported to the
session.
"""

import asyncio

from pathlib import Path

import httpx

from app.mcp.channel.text import IDENTIFIER, clean, meta, refs_line
from tests.bridge_live import Live, serve
from tests.channel_support import BRIDGE, channel_config, claude_session, lab, say, user


def test_capabilities_push_reply_and_relayed_tools(tmp_path: Path) -> None:
    """
    The channel declares claude/channel and tools (no permission relay),
    pushes the user's message with valid meta and the attached refs,
    acknowledges it, never pushes agent messages, posts replies as the
    channel's agent and relays Phantom's tools.
    """

    async def scenario(live: Live):
        """
        Initialize, write as the user, write as the agent, reply.
        """

        issued = await live.token('channel')

        async with claude_session(channel_config(live, issued.plaintext)) as claude:
            initialized = claude.answers[1]['result']
            tools = (await claude.request('tools/list'))['result']['tools']
            room = await lab(live, issued.plaintext)
            chat = room['chat']

            first = await say(live, chat['id'], 'Look at the login flow', 'u1', [{'kind': 'flow', 'id': 812}, {'kind': 'note', 'id': 5}])
            pushed = await claude.wait_for()

            async with httpx.AsyncClient(base_url=live.base) as http:
                agent_headers = {'Authorization': f'Bearer {issued.plaintext}', 'X-Phantom-Agent': room['agent_id'], 'Idempotency-Key': 'a1'}
                await http.post(f'{BRIDGE}/conversations/{chat["id"]}/messages', headers=agent_headers, json={'content': 'agent says hi'})

            await say(live, chat['id'], 'second', 'u2')
            after = await claude.wait_for(count=2)

            reply = await claude.request('tools/call', {'name': 'phantom_reply', 'arguments': {'conversation_id': chat['id'], 'text': 'Reading flow 812 now.'}})
            history = await claude.request('tools/call', {'name': 'phantom_conversation', 'arguments': {'conversation_id': chat['id'], 'limit': 10}})
            workspace = await claude.request('tools/call', {'name': 'workspace_get', 'arguments': {}})
            messages = (await user(live, 'GET', f'{BRIDGE}/conversations/{chat["id"]}/messages'))['items']

        return initialized, tools, first, pushed, after, reply, history, workspace, messages, room

    initialized, tools, first, pushed, after, reply, history, workspace, messages, room = asyncio.run(serve(tmp_path, scenario))
    capabilities = initialized['capabilities']
    names = [tool['name'] for tool in tools]

    assert capabilities['experimental'] == {'claude/channel': {}} and 'tools' in capabilities
    assert 'phantom_reply' in initialized['instructions'] and 'conversation_id' in initialized['instructions']
    assert 'research data' in initialized['instructions'] and initialized['protocolVersion'] == '2025-06-18'
    assert names[:2] == ['phantom_reply', 'phantom_conversation'] and 'workspace_get' in names

    event = pushed[0]

    assert event['content'] == 'Look at the login flow\n\nAttached: flow:812, note:5'
    assert event['meta'] == {'conversation_id': str(room['chat']['id']), 'message_id': str(first['id']), 'sender': 'phantom_user'}
    assert all(IDENTIFIER.match(key) for key in event['meta'])
    assert [item['content'] for item in after] == ['Look at the login flow\n\nAttached: flow:812, note:5', 'second']

    assert reply['result']['isError'] is False and 'Sent to Phantom conversation' in reply['result']['content'][0]['text']
    assert '#1 user (text): Look at the login flow' in history['result']['content'][0]['text']
    assert workspace['result']['isError'] is False and 'Channel lab' in workspace['result']['content'][0]['text']

    assert [(item['sender']['kind'], item['content']) for item in messages] == [
        ('user', 'Look at the login flow'), ('agent', 'agent says hi'), ('user', 'second'), ('agent', 'Reading flow 812 now.'),
    ]
    assert messages[-1]['sender']['agent_id'] == room['agent_id']
    assert messages[0]['delivery'] == 'delivered' and messages[2]['delivery'] == 'delivered'


def test_handshake_only_and_switch_reported(tmp_path: Path) -> None:
    """
    A 2026-07-28 discovery probe is refused, so Claude Code falls back to
    the handshake that can carry channel events. Turning MCP off is told
    to the session once and makes tools answer why; turning it on again
    is told too.
    """

    async def scenario(live: Live):
        """
        Probe, initialize, switch off and on.
        """

        issued = await live.token('channel-switch')

        async with claude_session(channel_config(live, issued.plaintext), initialize=False) as claude:
            probe = await claude.request('server/discover', {'_meta': {'io.modelcontextprotocol/protocolVersion': '2026-07-28', 'io.modelcontextprotocol/clientInfo': {'name': 'claude-code', 'version': '2'}}})
            initialized = await claude.initialize()
            room = await lab(live, issued.plaintext)

            await user(live, 'PUT', '/api/v1/settings/mcp', json={'enabled': False})

            told = await claude.wait_for()
            refused = await claude.request('tools/call', {'name': 'phantom_reply', 'arguments': {'conversation_id': room['chat']['id'], 'text': 'hello?'}})

            await user(live, 'PUT', '/api/v1/settings/mcp', json={'enabled': True})

            back = await claude.wait_for(count=2, timeout=30)

        return probe, initialized, told, refused, back

    probe, initialized, told, refused, back = asyncio.run(serve(tmp_path, scenario))

    assert 'error' in probe and 'experimental' in initialized['capabilities']
    assert told[0]['meta'] == {'sender': 'phantom', 'status': 'disabled'} and 'turned off in Settings' in told[0]['content']
    assert refused['result']['isError'] is True and 'turned off in Settings' in refused['result']['content'][0]['text']
    assert back[1]['meta'] == {'sender': 'phantom', 'status': 'connected'}


def test_text_is_cleaned_bounded_and_meta_keys_are_identifiers() -> None:
    """
    Control and direction-override characters go, newlines stay, long
    text is cut with a marker, meta keeps identifier keys only and refs
    become kind:id labels.
    """

    assert clean('a\x1b[31mb‮c\r\nd\te\x00', 100) == 'a[31mbc\nd\te'
    assert clean('x' * 30, 10).startswith('x' * 10 + '\n[20 more characters')
    assert clean(None, 10) == ''
    assert meta({'conversation_id': 3, 'bad-key': 'x', 'sender': 'phantom_user', 'none': None}) == {'conversation_id': '3', 'sender': 'phantom_user'}
    assert refs_line([{'kind': 'flow', 'id': 812}, {'kind': 'note', 'id': 5, 'revision_id': 2}, {'kind': 'bad kind', 'id': 1}]) == 'Attached: flow:812, note:5@2'
    assert refs_line([]) == ''
