"""
The channel across failures and with the permission relay: a dropped
event stream resumes from its cursor without a duplicate or a lost push,
a retried reply reuses its Idempotency-Key, and Claude Code's permission
prompts are relayed only when opted in.
"""

import asyncio

from pathlib import Path
from typing import List

import anyio
import httpx

from app.mcp.channel.client import BridgeClient
from app.mcp.channel.config import ChannelConfig
from app.mcp.channel.states import ChannelState
from app.mcp.channel.outbox import Outbox
from app.mcp.channel.tools import ChannelTools
from tests.bridge_live import Live, serve
from tests.channel_support import BRIDGE, channel_config, claude_session, lab, say, user


PERMISSION = 'notifications/claude/channel/permission'


class DroppedStream(httpx.AsyncByteStream):
    """
    An event stream that breaks right after its first message event.
    """

    def __init__(self, inner: httpx.AsyncByteStream):
        self.inner = inner

    async def __aiter__(self):
        """
        Pass chunks through until a message event went by, then fail.
        """

        async for chunk in self.inner:
            yield chunk

            if b'event: message.created' in chunk:
                raise httpx.RemoteProtocolError('connection dropped')

    async def aclose(self) -> None:
        """
        Close the real stream.
        """

        await self.inner.aclose()


class DroppingTransport(httpx.AsyncHTTPTransport):
    """
    A real transport whose first event stream drops; records the cursor
    of every stream it opens.
    """

    def __init__(self):
        super().__init__()

        self.cursors: List[str] = []

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        """
        Forward, breaking the first `/events` stream.
        """

        response = await super().handle_async_request(request)

        if request.url.path.endswith('/bridge/events'):
            self.cursors.append(request.headers.get('last-event-id', ''))

            if len(self.cursors) == 1:
                response.stream = DroppedStream(response.stream)

        return response


def test_dropped_stream_resumes_without_duplicates_or_loss(tmp_path: Path) -> None:
    """
    The first stream breaks after the first message; the message written
    during the outage arrives after the reconnect, which resumes from the
    last event id; nothing is pushed twice.
    """

    transport = DroppingTransport()

    async def scenario(live: Live):
        """
        Write, lose the stream, write again, reconnect.
        """

        issued = await live.token('channel-resume')
        http = httpx.AsyncClient(transport=transport, timeout=httpx.Timeout(30.0, connect=5.0))

        async with claude_session(channel_config(live, issued.plaintext), http) as claude:
            room = await lab(live, issued.plaintext)

            with anyio.fail_after(10):
                while not transport.cursors:
                    await asyncio.sleep(0.05)

            await say(live, room['chat']['id'], 'before the drop', 'r1')
            await claude.wait_for()

            await say(live, room['chat']['id'], 'during the outage', 'r2')
            pushed = await claude.wait_for(count=2, timeout=20)

            await say(live, room['chat']['id'], 'after', 'r3')
            pushed = await claude.wait_for(count=3, timeout=20)
            await asyncio.sleep(0.5)

        return pushed, transport.cursors

    pushed, cursors = asyncio.run(serve(tmp_path, scenario))

    assert [item['content'] for item in pushed] == ['before the drop', 'during the outage', 'after']
    assert len(cursors) >= 2 and int(cursors[1]) > int(cursors[0])


def test_retried_reply_reuses_its_idempotency_key() -> None:
    """
    A reply whose first send fails in transit is sent again with the
    same Idempotency-Key, so Phantom stores it once.
    """

    keys: List[str] = []

    def answer(request: httpx.Request) -> httpx.Response:
        """
        Fail the first send, accept the second.
        """

        keys.append(request.headers['idempotency-key'])

        if len(keys) == 1:
            raise httpx.ConnectError('dropped', request=request)

        return httpx.Response(201, json={'id': 41, 'seq': 2})

    config = ChannelConfig(mcp_url='http://phantom.test/mcp', bridge_url='http://phantom.test/api/v1/bridge', token='phm_pat_test')
    client = BridgeClient(config, httpx.AsyncClient(transport=httpx.MockTransport(answer)))
    tools = ChannelTools(client, None, ChannelState(Outbox(None)))

    result = asyncio.run(tools.reply({'conversation_id': 3, 'text': 'hi'}))

    assert result.is_error is False and len(keys) == 2 and keys[0] == keys[1] and keys[0].startswith('claude-code-')


def test_permission_relay_is_off_by_default(tmp_path: Path) -> None:
    """
    Without the opt-in the capability is not declared and a permission
    request files no approval. A Read only token (no bridge.update, so
    no ack) still marks the pushed message delivered.
    """

    async def scenario(live: Live):
        """
        Ask for a permission with the relay off.
        """

        issued = await live.token('channel-norelay', preset='read_only')

        async with claude_session(channel_config(live, issued.plaintext)) as claude:
            capabilities = claude.answers[1]['result']['capabilities']
            room = await lab(live, issued.plaintext)

            await say(live, room['chat']['id'], 'run ls', 'p1')
            await claude.wait_for()
            await claude.notify('notifications/claude/channel/permission_request', {'request_id': 'abcde', 'tool_name': 'Bash', 'description': 'List files', 'input_preview': '{"command": "ls"}'})
            await asyncio.sleep(1.0)

            approvals = await user(live, 'GET', f'{BRIDGE}/approvals', params={})
            messages = (await user(live, 'GET', f'{BRIDGE}/conversations/{room["chat"]["id"]}/messages'))['items']

        return capabilities, approvals, messages

    capabilities, approvals, messages = asyncio.run(serve(tmp_path, scenario))

    assert capabilities['experimental'] == {'claude/channel': {}}
    assert approvals == []
    assert messages[0]['delivery'] == 'delivered'


def test_permission_relay_when_opted_in(tmp_path: Path) -> None:
    """
    Opted in: the capability is declared, a prompt becomes an approval
    card marked as a Claude Code local tool in the conversation the user
    wrote from, and the user's decision goes back as the verdict.
    """

    async def scenario(live: Live):
        """
        Write, get a prompt, approve one and deny another.
        """

        issued = await live.token('channel-relay')

        async with claude_session(channel_config(live, issued.plaintext, permissions=True)) as claude:
            capabilities = claude.answers[1]['result']['capabilities']
            room = await lab(live, issued.plaintext)

            await say(live, room['chat']['id'], 'list the files', 'p1')
            await claude.wait_for()

            decided = []

            for request_id, decision in (('abcde', 'approve'), ('fghij', 'deny')):
                await claude.notify('notifications/claude/channel/permission_request', {'request_id': request_id, 'tool_name': 'Bash', 'description': 'List files', 'input_preview': '{"command": "ls -la"}'})

                pending = []

                with anyio.fail_after(10):
                    while not pending:
                        await asyncio.sleep(0.1)
                        pending = await user(live, 'GET', f'{BRIDGE}/approvals', params={'state': 'pending'})

                decided.append(pending[0])

                await user(live, 'POST', f'{BRIDGE}/approvals/{pending[0]["id"]}', json={'decision': decision})

            verdicts = await claude.wait_for(PERMISSION, count=2)

        return capabilities, decided, verdicts, room

    capabilities, decided, verdicts, room = asyncio.run(serve(tmp_path, scenario))

    assert capabilities['experimental'] == {'claude/channel': {}, 'claude/channel/permission': {}}
    assert decided[0]['operation'] == 'Claude Code local tool: Bash' and decided[0]['conversation_id'] == room['chat']['id']
    assert 'ls -la' in decided[0]['reason'] and 'Phantom\'s token grants do not limit it' in decided[0]['reason']
    assert verdicts == [{'request_id': 'abcde', 'behavior': 'allow'}, {'request_id': 'fghij', 'behavior': 'deny'}]
