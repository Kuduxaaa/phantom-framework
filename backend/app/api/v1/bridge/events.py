"""
The Bridge event stream (SSE), its long-poll fallback and the workspace
context.

`GET /bridge/events?after=<id>` streams stored events after the cursor
(`Last-Event-ID` wins when a client reconnects), then new ones as they
commit, plus ephemeral `message.delta` and `context.updated` events, with
a comment line every `BRIDGE_HEARTBEAT_SECONDS` (15 s). An agent's stream
carries only events of its conversations and workspace and closes with
`stream.closed {reason}` when its token is revoked, rotated or edited or
the agent is disconnected. `GET /bridge/events/poll` answers the same
stored events as JSON, waiting up to `wait` seconds for the first.
"""

import asyncio

from typing import AsyncIterator, Optional

import anyio

from fastapi import APIRouter, Header, Query
from fastapi.responses import StreamingResponse

from app.api.deps import ContainerDep
from app.api.v1.bridge.deps import Bridge, Caller
from app.core.agents.permissions import Action
from app.core.agents.principal import Principal
from app.core.bridge.protocol import MAX_POLL_WAIT, EventType
from app.core.bridge.sse import comment, frame, resume_cursor, retry
from app.runtime.container import Container
from app.schemas.bridge import ContextRead, PollRead
from app.services.bridge import sees
from app.services.bridge.access import BridgeAccess, is_user
from app.services.bridge.event_reads import BATCH


router = APIRouter(prefix='/bridge', tags=['bridge'])

SSE_HEADERS = {'Cache-Control': 'no-store', 'X-Accel-Buffering': 'no'}


def opened(principal: Optional[Principal]) -> None:
    """
    Refuse a stream to an agent without an identity or `bridge.read`.
    """

    BridgeAccess.check(principal, Action.READ)

    if not is_user(principal):
        BridgeAccess.agent_id_of(principal)


async def read(container: Container, principal: Optional[Principal], cursor: int) -> PollRead:
    """
    Events after a cursor, in a unit of work of their own. The read is
    shielded: a client that disconnects cancels the stream, and a read
    cancelled half-way would hand its connection back to the pool inside
    an open transaction, holding SQLite's lock against every writer.
    """

    with anyio.CancelScope(shield=True):
        async with container.session_factory() as session:
            return await container.bridge.services(session).events.read(principal, cursor, BATCH)


async def stream(container: Container, principal: Optional[Principal], cursor: int) -> AsyncIterator[str]:
    """
    The SSE body of one reader.
    """

    hub = container.agents.hub
    heartbeat = container.settings.BRIDGE_HEARTBEAT_SECONDS
    token_id = None if is_user(principal) else principal.token_id
    agent_id = None if is_user(principal) else principal.agent_id

    with hub.listen() as listener, container.agents.streams.track(token_id, agent_id, wake=listener.wake.set, kind='bridge') as handle:
        yield retry()

        first = True

        while True:
            if handle.closed:
                yield frame(EventType.STREAM_CLOSED.value, {'reason': handle.reason})

                return

            page = await read(container, principal, cursor)

            if first and page.reset:
                yield frame(EventType.STREAM_RESET.value, {'cursor': cursor, 'reason': 'retention'})

            first = False

            for event in page.events:
                yield frame(event.type, event.model_dump(mode='json'), event.id)

            cursor = page.cursor

            if len(page.events) == BATCH:
                continue

            for event in listener.drain():
                if sees(principal, event):
                    yield frame(event.type, event.data)

            if not await listener.wait(heartbeat):
                yield comment()


@router.get('/events')
async def events(
    caller:        Caller,
    container:     ContainerDep,
    after:         Optional[int] = Query(default=None, ge=0),
    last_event_id: Optional[str] = Header(default=None, alias='Last-Event-ID'),
) -> StreamingResponse:
    """
    Server-Sent Events after a cursor (`Last-Event-ID` or `after`; 0 or
    omitted: from the oldest kept event).
    """

    opened(caller)

    body = stream(container, caller, resume_cursor(after, last_event_id))

    return StreamingResponse(body, media_type='text/event-stream', headers=SSE_HEADERS)


@router.get('/events/poll', response_model=PollRead)
async def poll(
    caller:        Caller,
    container:     ContainerDep,
    after:         Optional[int] = Query(default=None, ge=0),
    wait:          float = Query(default=0, ge=0, le=MAX_POLL_WAIT),
    last_event_id: Optional[str] = Header(default=None, alias='Last-Event-ID'),
) -> PollRead:
    """
    Stored events after a cursor as JSON; with `wait`, hold the request
    up to that many seconds (25 at most) until one arrives.
    """

    opened(caller)

    cursor = resume_cursor(after, last_event_id)
    loop = asyncio.get_running_loop()
    deadline = loop.time() + wait

    with container.agents.hub.listen() as listener:
        page = await read(container, caller, cursor)

        while not page.events and (remaining := deadline - loop.time()) > 0:
            if await listener.wait(remaining):
                page = await read(container, caller, cursor)

        return page


@router.get('/context', response_model=ContextRead)
async def workspace_context(
    caller:          Caller,
    bridge:          Bridge,
    window:          Optional[str] = Query(default=None, pattern=r'^[A-Za-z0-9_-]{1,64}$'),
    conversation_id: Optional[int] = Query(default=None, ge=1),
) -> ContextRead:
    """
    The workspace context the caller may see: filtered by its grants and
    workspace, redacted, capped and marked untrusted; `shared: false` when
    no conversation of the agent shares context.
    """

    return await bridge.context.view(caller, window, conversation_id)
