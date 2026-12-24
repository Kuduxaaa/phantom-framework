"""
Event bus.

Domain events (scan state changes, new findings, captured proxy flows) are
published here and fanned out to subscribers such as WebSocket connections.

`EventBus` is an interface so the in-process implementation can later be
replaced by a broker-backed one (Redis, NATS) when scans run on remote
workers. Subscribers get bounded queues: a slow consumer loses its oldest
events instead of blocking publishers or growing memory without limit.
"""

import asyncio
import time

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any, AsyncIterator, Dict, Optional, Set


@dataclass(frozen=True)
class Event:
    """
    Immutable domain event.

    Attributes:
        type: Dotted event name, e.g. 'scan.updated' or 'proxy.flow'.
        data: JSON-serialisable payload.
        ts: Unix timestamp of publication.
        window: Browser window the event is for, or None for every
            connection of the workspace (`ui.action`, agent interface control).
    """

    type: str
    data: Dict[str, Any]
    ts: float = field(default_factory=time.time)
    window: Optional[str] = None

    def to_message(self) -> Dict[str, Any]:
        """
        Serialise the event for transport.

        Returns:
            Plain dictionary safe to send as JSON.
        """

        return {
            'type':     self.type,
            'ts':       self.ts,
            'data':     self.data,
        }


class Subscription:
    """
    A subscriber's bounded inbox.

    Iterate it with `async for` to receive events. When the inbox is full the
    oldest event is discarded and `dropped` is incremented.
    """

    def __init__(self, bus: 'EventBus', maxsize: int):
        self._bus = bus
        self._queue: asyncio.Queue[Event] = asyncio.Queue(maxsize=maxsize)
        self.dropped = 0

    def deliver(self, event: Event) -> None:
        """
        Put an event in the inbox without blocking.

        Args:
            event: Event to deliver.
        """

        if self._queue.full():
            self._queue.get_nowait()
            self.dropped += 1

        self._queue.put_nowait(event)

    async def get(self) -> Event:
        """
        Wait for the next event.

        Returns:
            The next event in publication order.
        """

        return await self._queue.get()

    def close(self) -> None:
        """
        Detach from the bus.
        """

        self._bus.unsubscribe(self)

    async def __aiter__(self) -> AsyncIterator[Event]:
        """
        Iterate over incoming events forever.

        Yields:
            Events as they are published.
        """

        while True:
            yield await self.get()


class EventBus(ABC):
    """
    Publish/subscribe interface for domain events.
    """

    @abstractmethod
    async def publish(self, event: Event) -> None:
        """
        Publish an event to every current subscriber.

        Args:
            event: Event to publish.
        """

    @abstractmethod
    def subscribe(self, maxsize: int = 1000) -> Subscription:
        """
        Create a new subscription.

        Args:
            maxsize: Inbox capacity before old events are dropped.

        Returns:
            Subscription to iterate.
        """

    @abstractmethod
    def unsubscribe(self, subscription: Subscription) -> None:
        """
        Remove a subscription.

        Args:
            subscription: Subscription to remove.
        """

    async def emit(
        self,
        type:     str,
        data:     Dict[str, Any],
        ) -> None:
        """
        Convenience wrapper that builds and publishes an Event.

        Args:
            type: Event name.
            data: Event payload.
        """

        await self.publish(Event(type=type, data=data))


class InMemoryEventBus(EventBus):
    """
    Single-process event bus backed by per-subscriber asyncio queues.
    """

    def __init__(self) -> None:
        self._subscriptions: Set[Subscription] = set()

    async def publish(self, event: Event) -> None:
        """
        Deliver an event to all subscribers.

        Args:
            event: Event to publish.
        """

        for subscription in list(self._subscriptions):
            subscription.deliver(event)

    def subscribe(self, maxsize: int = 1000) -> Subscription:
        """
        Register a new bounded subscription.

        Args:
            maxsize: Inbox capacity.

        Returns:
            The new subscription.
        """

        subscription = Subscription(self, maxsize)
        self._subscriptions.add(subscription)

        return subscription

    def unsubscribe(self, subscription: Subscription) -> None:
        """
        Remove a subscription if it is still registered.

        Args:
            subscription: Subscription to remove.
        """

        self._subscriptions.discard(subscription)

    @property
    def subscriber_count(self) -> int:
        """
        Number of active subscriptions.

        Returns:
            Subscriber count.
        """

        return len(self._subscriptions)
