"""
Wake-ups and ephemeral events for open Bridge streams.

Stored events live in `agent_events`; the hub never carries them. After a
Bridge change commits, its service calls `notify()` and every open stream
re-reads the log after its cursor. Ephemeral events (`message.delta`,
`context.updated`) are never stored: `publish()` puts them in each open
stream's bounded inbox, and a stream that falls behind loses the oldest
(a client that misses deltas reads the final message).
"""

import asyncio

from collections import deque
from contextlib import contextmanager
from dataclasses import dataclass, field
from typing import Any, Deque, Dict, FrozenSet, Iterator, List, Set


INBOX = 500


@dataclass(frozen=True)
class Ephemeral:
    """
    One ephemeral event.

    Attributes:
        type: Event type.
        data: Event object.
        agent_ids: Agents it concerns (the user receives every event).
    """

    type:      str
    data:      Dict[str, Any]
    agent_ids: FrozenSet[int] = frozenset()


@dataclass(eq=False)
class Listener:
    """
    One open stream's wake-up flag and ephemeral inbox.
    """

    wake:    asyncio.Event = field(default_factory=asyncio.Event)
    inbox:   Deque[Ephemeral] = field(default_factory=lambda: deque(maxlen=INBOX))
    dropped: int = 0

    def drain(self) -> List[Ephemeral]:
        """
        Take every ephemeral event received so far.
        """

        events = list(self.inbox)
        self.inbox.clear()

        return events

    async def wait(self, seconds: float) -> bool:
        """
        Wait for a wake-up.

        Returns:
            True when woken, False on timeout.
        """

        try:
            await asyncio.wait_for(self.wake.wait(), seconds)

        except TimeoutError:
            return False

        finally:
            self.wake.clear()

        return True


class BridgeHub:
    """
    The open Bridge streams of this process.
    """

    def __init__(self) -> None:
        self._listeners: Set[Listener] = set()

    @contextmanager
    def listen(self) -> Iterator[Listener]:
        """
        Register a stream for the duration of a block.
        """

        listener = Listener()
        self._listeners.add(listener)

        try:
            yield listener

        finally:
            self._listeners.discard(listener)

    def notify(self) -> None:
        """
        Wake every stream: the event log has new rows.
        """

        for listener in list(self._listeners):
            listener.wake.set()

    def publish(self, event: Ephemeral) -> None:
        """
        Hand an ephemeral event to every stream.
        """

        for listener in list(self._listeners):
            if len(listener.inbox) == listener.inbox.maxlen:
                listener.dropped += 1

            listener.inbox.append(event)
            listener.wake.set()

    @property
    def listener_count(self) -> int:
        """
        Number of open streams.
        """

        return len(self._listeners)
