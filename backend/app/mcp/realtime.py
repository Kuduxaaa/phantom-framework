"""
Resource change notifications for MCP clients.

Clients on the 2026-07-28 protocol open a `subscriptions/listen` stream
(a POST whose response is an SSE stream, so it works on the stateless
endpoint) naming the resource URIs they care about. `EventBridge` is the
MCP server's subscription bus: while at least one stream is open it reads
the workstation's event bus, maps each domain event to the resource URIs
it changes, coalesces bursts and publishes `ResourceUpdated` for them.

Notifications carry only a URI, never data: the client re-reads the
resource, which is redacted by the MCP policy. Older clients have no
standing stream on a stateless endpoint and poll the same resources.
"""

import asyncio

from typing import Callable, Iterable, Optional, Set

from mcp.server.subscriptions import InMemorySubscriptionBus, ResourceUpdated, ServerEvent

from app.core.events import Event, EventBus, Subscription
from app.mcp.resources.bridge import BRIDGE_INBOX
from app.mcp.resources.catalog import INTERCEPT_QUEUE, PROXY_STATUS, FINDINGS, RECENT_FLOW_LIST, SCAN, WORKSPACE
from app.mcp.resources.skills import SKILL, SKILLS


COALESCE_SECONDS = 0.2

WORKSPACE_CHILDREN = ('target.', 'finding.', 'scan.')

BRIDGE_EVENTS = ('bridge.conversation', 'bridge.message', 'bridge.task', 'bridge.approval')


def changes_flow_marks(event: Event) -> bool:
    """
    Whether an event changes the bookmarks or tags that flow summaries
    carry: a flow annotation changed, or a tag was deleted.

    Args:
        event: Domain event.

    Returns:
        True when the recent flows resource is affected.
    """

    if event.type == 'annotation.updated':
        return event.data.get('kind') == 'flow'

    return event.type == 'tag.updated' and event.data.get('action') == 'deleted'


def resource_uris(event: Event) -> Set[str]:
    """
    The resource URIs a domain event changes.

    Args:
        event: Domain event.

    Returns:
        Concrete resource URIs; empty when no resource is affected.
    """

    uris: Set[str] = set()
    kind = event.type

    if kind.startswith(('workspace.', *WORKSPACE_CHILDREN)):
        uris.add(WORKSPACE)

    if kind.startswith('finding.'):
        uris.add(FINDINGS)

    if kind in ('proxy.flow', 'proxy.cleared', 'proxy.imported', 'proxy.flows.deleted'):
        uris.add(RECENT_FLOW_LIST)

    if changes_flow_marks(event):
        uris.add(RECENT_FLOW_LIST)

    scan_id = event.data.get('scan_id', event.data.get('id')) if kind.startswith('scan.') else None

    if isinstance(scan_id, int):
        uris.add(SCAN.format(scan_id=scan_id))

    if kind == 'proxy.status' or kind.startswith('intercept.'):
        uris.add(PROXY_STATUS)

    if kind.startswith('intercept.'):
        uris.add(INTERCEPT_QUEUE)

    if kind.startswith('skill.'):
        uris.add(SKILLS)
        uris.add(SKILL.format(skill_id=event.data.get('id')))

    if kind in BRIDGE_EVENTS:
        uris.add(BRIDGE_INBOX)

    return uris


class EventBridge(InMemorySubscriptionBus):
    """
    Subscription bus that feeds listen streams from the domain event bus.

    The bridge reads the event bus only while a listen stream is open: the
    first stream starts the pump, the last one to close stops it.

    Attributes:
        events: Domain event bus of the workstation.
        interval: Seconds over which bursts of events are coalesced.
    """

    def __init__(self, events: EventBus, interval: float = COALESCE_SECONDS):
        super().__init__()

        self.events = events
        self.interval = interval
        self._streams = 0
        self._task: Optional[asyncio.Task] = None

    def subscribe(self, listener: Callable[[ServerEvent], None]) -> Callable[[], None]:
        """
        Register a listen stream and start pumping events for it.

        Args:
            listener: Stream callback from the SDK's listen handler.

        Returns:
            Idempotent unsubscribe callable.
        """

        unsubscribe = super().subscribe(listener)
        released = False

        self._streams += 1

        if self._task is None:
            self._task = asyncio.get_running_loop().create_task(self._pump(self.events.subscribe()))

        def release() -> None:
            """
            Unregister the stream; stop pumping after the last one.
            """

            nonlocal released

            if released:
                return

            released = True
            unsubscribe()
            self._streams -= 1

            if self._streams == 0 and self._task is not None:
                self._task.cancel()
                self._task = None

        return release

    async def _collect(self, inbox: Subscription, first: Event) -> Set[str]:
        """
        Gather the URIs of an event and of those that follow it closely.

        Args:
            inbox: Event bus subscription.
            first: Event that opened the window.

        Returns:
            URIs to notify.
        """

        loop = asyncio.get_running_loop()
        deadline = loop.time() + self.interval
        uris = resource_uris(first)

        while (remaining := deadline - loop.time()) > 0:
            try:
                event = await asyncio.wait_for(inbox.get(), remaining)

            except TimeoutError:
                break

            uris |= resource_uris(event)

        return uris

    async def _pump(self, inbox: Subscription) -> None:
        """
        Forward domain events as resource updates until cancelled.

        Args:
            inbox: Event bus subscription opened by the first stream.
        """

        try:
            while True:
                uris = await self._collect(inbox, await inbox.get())

                await self.publish_all(sorted(uris))

        finally:
            inbox.close()

    async def publish_all(self, uris: Iterable[str]) -> None:
        """
        Publish one update per URI.

        Args:
            uris: Changed resource URIs.
        """

        for uri in uris:
            await self.publish(ResourceUpdated(uri))
