"""
Capability manifest entries of the Agent Bridge (`docs/agents/bridge-protocol.md`).

Part of `app.mcp.capabilities`, kept apart by concern. The `gui` fields
name the calls of the Agent page and panel (Phase C, `bridgeApi` in
`frontend/src/api/resources.ts`).
"""

from typing import Tuple

from app.mcp.capabilities import Capability


BRIDGE: Tuple[Capability, ...] = (
    Capability(
        name   = 'Agent Bridge: handshake and conversations',
        rest   = (
            'POST /bridge/hello',
            'GET /bridge/conversations',
            'POST /bridge/conversations',
            'GET /bridge/conversations/{conversation_id}',
            'PATCH /bridge/conversations/{conversation_id}',
        ),
        gui    = ('bridgeApi.conversations', 'bridgeApi.createConversation', 'bridgeApi.conversation', 'bridgeApi.updateConversation'),
        tests  = ('test_bridge_protocol.py', 'test_bridge_client.py', 'agentRefs.spec.ts'),
        policy = 'bridge grants; agents see only their own conversations; pin, archive, rename and context sharing are user-only',
        notes  = (
            ('mcp', 'MCP-only agents use the inbox tools below; hello is the Bridge API handshake'),
            ('gui', 'Agent page and panel: list, search, pinned, archived, rename, pin, archive, context sharing; hello is for agents'),
        ),
    ),
    Capability(
        name   = 'Agent Bridge: messages (idempotent send, delivery, streaming)',
        rest   = (
            'GET /bridge/conversations/{conversation_id}/messages',
            'POST /bridge/conversations/{conversation_id}/messages',
            'POST /bridge/messages/ack',
            'POST /bridge/messages/{message_id}/fail',
            'POST /bridge/messages/{message_id}/retry',
            'PUT /bridge/messages/{message_id}',
            'POST /bridge/messages/{message_id}/deltas',
            'POST /bridge/messages/{message_id}/finalize',
        ),
        mcp    = ('bridge_inbox', 'bridge_reply', 'phantom://bridge/inbox'),
        gui    = ('bridgeApi.messages', 'bridgeApi.send', 'bridgeApi.retry', 'bridgeApi.edit'),
        tests  = ('test_bridge_messages.py', 'test_bridge_streaming.py', 'test_mcp_bridge.py', 'test_bridge_client.py', 'agentStream.spec.ts', 'agentRefs.spec.ts', 'agentRewind.spec.ts'),
        policy = 'Sender from the principal only; Idempotency-Key per sender; gapless seq; queued until fetched or acknowledged',
        notes  = (
            ('mcp', 'MCP only: checks for messages, no push (inbox resource updates for 2026-07-28 clients)'),
            ('gui', 'read, idempotent send, retry and edit (user only: goes back to the message with a model provider); ack, fail, deltas and finalize are for agents; live bridge.message and bridge.delta over WS /ws'),
        ),
    ),
    Capability(
        name   = 'Agent Bridge: tasks and approvals',
        rest   = (
            'GET /bridge/tasks',
            'POST /bridge/tasks',
            'GET /bridge/tasks/{task_id}',
            'POST /bridge/tasks/{task_id}/claim',
            'POST /bridge/tasks/{task_id}/progress',
            'POST /bridge/tasks/{task_id}/complete',
            'POST /bridge/tasks/{task_id}/fail',
            'POST /bridge/tasks/{task_id}/cancel',
            'POST /bridge/tasks/{task_id}/pause',
            'POST /bridge/tasks/{task_id}/resume',
            'GET /bridge/approvals',
            'POST /bridge/approvals',
            'GET /bridge/approvals/{approval_id}',
            'POST /bridge/approvals/{approval_id}',
        ),
        mcp    = ('task_claim', 'task_update'),
        gui    = ('bridgeApi.tasks', 'bridgeApi.cancelTask', 'bridgeApi.pauseTask', 'bridgeApi.resumeTask', 'bridgeApi.approvals', 'bridgeApi.standing', 'bridgeApi.decide'),
        tests  = ('test_bridge_tasks.py', 'test_bridge_approvals.py', 'test_mcp_bridge.py', 'test_bridge_client.py', 'agentRefs.spec.ts'),
        policy = 'Leases by conditional update (409 on duplicate claim or stale lease); bounded retries; sensitive tasks paused on restart; approvals decided by the user only; authorization changes cancel open work',
        notes  = (
            ('mcp', 'claim and update under the lease; approvals over the Bridge API'),
            ('gui', 'progress rows, cancel (Stop), pause, resume, approval cards decided by the user; claim and leases are for agents'),
        ),
    ),
    Capability(
        name   = 'Agent Bridge: event stream (SSE, long-poll)',
        rest   = ('GET /bridge/events', 'GET /bridge/events/poll'),
        tests  = ('test_bridge_events.py', 'test_bridge_client.py'),
        policy = 'Durable ordered events written with the change; resume with Last-Event-ID; only events the reader may read; bounded retention',
        notes  = (
            ('mcp', 'inbox resource updates instead'),
            ('gui', 'the interface receives the same events on WS /ws'),
        ),
    ),
    Capability(
        name   = 'MCP server switch and Claude Code channel',
        rest   = ('GET /settings/mcp', 'PUT /settings/mcp'),
        gui    = ('settingsApi.mcp', 'settingsApi.saveMcp'),
        tests  = ('test_mcp_switch.py', 'test_mcp_channel.py', 'test_mcp_channel_relay.py', 'claudeCode.spec.ts'),
        policy = 'User only; agents refused (503 mcp_disabled while off, before any token check); the channel pushes only queued messages from the user; permission relay opt-in',
        notes  = (
            ('mcp', 'not writable by agents; off closes agent streams; backend/mcp_server.py --channel pushes Bridge messages into Claude Code'),
            ('gui', 'Settings > AI & Agents: MCP switch on Overview and Connections; Connect Claude Code steps with the commands of this machine after Add connection > Bridge'),
        ),
    ),
    Capability(
        name   = 'Workspace context (what the user is looking at)',
        rest   = ('GET /bridge/context',),
        mcp    = ('workspace_context_get',),
        tests  = ('test_bridge_context.py', 'test_mcp_bridge.py', 'agentContext.spec.ts'),
        policy = 'References and light summaries only; filtered by grants; MCP redaction policy; untrusted data; per-conversation sharing switch',
        notes  = (
            ('mcp', 'redacted, untrusted, only with a sharing conversation'),
            ('gui', 'published over WS /ws ({"op": "context"}) by useWorkspaceContext; the panel header shows it with the pause switch'),
        ),
    ),
    Capability(
        name   = 'Agent interface control (open, highlight, select, navigate)',
        mcp    = ('ui_open', 'ui_highlight', 'ui_select', 'ui_navigate'),
        tests  = ('test_ui_control.py', 'test_ui_channel.py', 'agentUiActions.spec.ts', 'agentHighlight.spec.ts'),
        policy = 'bridge.execute plus the read grant of what is shown; only windows sharing context in the conversation of the agent; acknowledged by the window; never sends, saves or deletes',
        notes  = (
            ('rest', 'agents drive the interface over MCP; the user drives it directly'),
            ('mcp', 'delivered, no_window or window_declined; unsaved work saved first'),
            ('gui', 'ui.action over WS /ws to one window, answered with {"op": "ui.ack"}; per-conversation Navigate chip in the conversation header'),
        ),
    ),
)
