"""
Realtime channel.

One WebSocket per client. Every client receives every event, except
those aimed at one window.

Protocol (JSON text frames):

    client -> {"op": "ping"}                        keepalive
    client -> {"op": "context", "window": "w1", "version": 3, "patch": {...}}
                                                   workspace context (or "replace")
    client -> {"op": "ui.ack", "action_id": "...", "status": "done", "detail": {}}
                                                   answer to an agent interface action
    server -> {"type": "hello", ...}                after connect
    server -> {"type": "pong", ...}                 keepalive reply
    server -> {"type": "context.ack" | "context.resync" | "context.error", "data": {...}}
    server -> {"type": "<event>", "ts": ..., "data": {...}}

Context messages feed the Workspace Context Service
(`app.services.bridge.context`, schema in `app.core.bridge.context_schema`).
Bridge events reach the interface here as `bridge.conversation`,
`bridge.message`, `bridge.delta`, `bridge.task`, `bridge.approval`,
`agent.status` and `context.updated`.

A connection carries the windows of its context messages. Events aimed
at one window (`ui.action`, `docs/agents/ui-control.md`) reach only the
connection that carries it, and only that connection may answer them
(`app.runtime.ui_channel`).

Browsers do not apply CORS to WebSockets, so the Origin header is checked
against the configured origins to prevent cross-site WebSocket hijacking.

Shutdown: the reader and the event pump run in one anyio task group. A
client that closes ends the reader (`WebSocketDisconnect`), which cancels
the pump, and the handler returns normally. Servers (uvicorn on shutdown,
Starlette's test client) may also cancel the handler's scope right after
the disconnect; structured cancellation is absorbed by that scope instead
of escaping as `CancelledError`. Work that touches the database (context
messages) runs shielded, so a cancellation never interrupts a session.
"""

import json

from dataclasses import dataclass, field
from typing import Set

import anyio

from fastapi import APIRouter, WebSocket, WebSocketDisconnect, status
from pydantic import ValidationError
from sqlalchemy.exc import SQLAlchemyError

from app.core.bridge.context_schema import MAX_FRAME_BYTES, ContextOp
from app.core.exceptions import PhantomError
from app.core.events import Event, Subscription
from app.runtime.container import Container


router = APIRouter(tags=['realtime'])


@dataclass
class ClientState:
    """
    Per-connection subscription state.

    Attributes:
        windows: Windows this connection publishes contexts for.
    """
    windows:  Set[str] = field(default_factory=set)

    def wants(self, event: Event) -> bool:
        """
        Whether an event should be delivered.

        Args:
            event: Published event.

        Returns:
            True, unless the event is aimed at a window this connection
            does not carry.
        """

        return event.window is None or event.window in self.windows


def origin_allowed(websocket: WebSocket, container: Container) -> bool:
    """
    Check the Origin header of a WebSocket handshake.

    Non-browser clients send no Origin and are allowed; browsers must come
    from a configured origin.

    Args:
        websocket: Incoming connection.
        container: Runtime container with settings.

    Returns:
        True if the connection may proceed.
    """

    origin = websocket.headers.get('origin')

    return origin is None or origin in container.settings.CORS_ORIGINS


async def _pump_events(websocket: WebSocket, subscription: Subscription, state: ClientState) -> None:
    """
    Forward bus events to the client until it goes away.

    Args:
        websocket: Client connection.
        subscription: Bus subscription.
        state: Client subscription state.
    """

    try:
        async for event in subscription:
            if state.wants(event):
                await websocket.send_text(json.dumps(event.to_message(), default=str))

    except (WebSocketDisconnect, RuntimeError):
        return


def context_reply(type: str, data: dict) -> dict:
    """
    A reply to a context message.
    """

    return {'type': type, 'data': data}


async def apply_context(container: Container, message: dict, size: int) -> dict:
    """
    Hand one context message to the Workspace Context Service.

    Args:
        container: Runtime container.
        message: Decoded message.
        size: Size of the raw frame.

    Returns:
        `context.ack` {status, window, version}, `context.resync` (send
        a replacement) or `context.error` {code, message, details}.
    """

    window = message.get('window') if isinstance(message.get('window'), str) else None

    if size > MAX_FRAME_BYTES:
        return context_reply('context.error', {'window': window, 'code': 'invalid_value', 'message': f'Context messages are at most {MAX_FRAME_BYTES} bytes', 'details': None})

    try:
        op = ContextOp.model_validate(message)

        async with container.session_factory() as session:
            result = await container.bridge.services(session).context.apply(op)

    except ValidationError as error:
        details = error.errors(include_url=False, include_input=False, include_context=False)
        return context_reply('context.error', {'window': window, 'code': 'invalid_value', 'message': 'The context is not valid', 'details': details})

    except PhantomError as error:
        return context_reply('context.error', {'window': window, 'code': error.code, 'message': error.message, 'details': error.details})

    except SQLAlchemyError:
        return context_reply('context.error', {'window': window, 'code': 'unavailable', 'message': 'The context could not be stored', 'details': None})

    return context_reply('context.resync' if result['status'] == 'resync' else 'context.ack', result)


def carry(state: ClientState, container: Container, reply: dict) -> None:
    """
    Record the window of an accepted context message on the connection.
    """

    window = (reply.get('data') or {}).get('window')

    if reply.get('type') == 'context.error' or not isinstance(window, str) or window in state.windows:
        return

    state.windows.add(window)
    container.bridge.state.ui.attach(window)


async def _read_commands(websocket: WebSocket, state: ClientState, container: Container) -> None:
    """
    Apply client commands until the client disconnects.

    Args:
        websocket: Client connection.
        state: Client subscription state.
        container: Runtime container.
    """

    try:
        await _command_loop(websocket, state, container)

    except (WebSocketDisconnect, RuntimeError):
        return


async def _command_loop(websocket: WebSocket, state: ClientState, container: Container) -> None:
    """
    Read and answer client commands.

    Raises:
        WebSocketDisconnect: The client closed the connection.
    """

    while True:
        raw = await websocket.receive_text()

        try:
            message = json.loads(raw)

        except (ValueError, TypeError):
            continue

        if not isinstance(message, dict):
            continue

        if message.get('op') == 'subscribe':
            await websocket.send_json({'type': 'subscribed', 'data': {}})

        elif message.get('op') == 'ping':
            await websocket.send_json({'type': 'pong', 'data': {}})

        elif message.get('op') == 'context':
            with anyio.CancelScope(shield=True):
                reply = await apply_context(container, message, len(raw))

            carry(state, container, reply)

            await websocket.send_json(reply)

        elif message.get('op') == 'ui.ack':
            container.bridge.state.ui.ack(message.get('action_id'), message.get('status'), message.get('detail'), state.windows)


@router.websocket('/ws')
async def realtime(websocket: WebSocket) -> None:
    """
    Realtime event stream.

    Args:
        websocket: Client connection.
    """

    container: Container = websocket.app.state.container

    if not origin_allowed(websocket, container):
        await websocket.close(code=status.WS_1008_POLICY_VIOLATION)

        return

    await websocket.accept()

    state = ClientState()
    subscription = container.bus.subscribe()

    await websocket.send_json({
        'type':     'hello',
        'data':     {'version': container.settings.VERSION},
    })

    try:
        async with anyio.create_task_group() as group:
            async def pump() -> None:
                """
                Forward events; a failed send ends the connection.
                """

                await _pump_events(websocket, subscription, state)
                group.cancel_scope.cancel()

            group.start_soon(pump)

            await _read_commands(websocket, state, container)

            group.cancel_scope.cancel()

    finally:
        subscription.close()
        container.bridge.state.ui.detach(state.windows)
