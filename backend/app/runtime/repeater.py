"""
Repeater sends in flight (`docs/guides/repeater.md`).

A tab sends one request at a time. The service that sends it runs the
network exchange as a task registered here, so a cancel request served
by another unit of work can stop it. Nothing is persisted: a send is
written once it has ended, and a restart ends every send in flight
without a record.
"""

import asyncio

from typing import Any, Awaitable, Callable, Dict, Optional

from app.core.exceptions import InvalidStateError


class RepeaterRuntime:
    """
    The sends in flight, by tab.

    Attributes:
        api_prefix: REST API prefix, for the agent guard on destinations.
        settings: Application settings, for the configuration key that
            decrypts session profiles.
    """

    def __init__(self, api_prefix: str):
        self.api_prefix = api_prefix
        self._running: Dict[int, asyncio.Task] = {}
        self.safety: Optional[Any] = None
        self.engagement: Optional[Any] = None
        self.settings: Optional[Any] = None

    def sending(self, tab_id: int) -> bool:
        """
        Whether a tab has a send in flight.
        """

        task = self._running.get(tab_id)

        return task is not None and not task.done()

    def refuse_if_sending(self, tab_id: int) -> None:
        """
        Refuse a second send of a tab.

        Raises:
            InvalidStateError: The tab already has a send in flight.
        """

        if self.sending(tab_id):
            raise InvalidStateError('This tab is already sending; wait for the response or cancel it', details={'tab_id': tab_id})

    def begin(self, tab_id: int, exchange: Callable[[], Awaitable[None]]) -> asyncio.Task:
        """
        Start a tab's network exchange as its send in flight. Nothing is
        sent when the tab is already sending: the check and the start are
        one step, whatever ran between the caller's own check and this.

        Args:
            tab_id: Sending tab.
            exchange: Makes the network exchange to run.

        Returns:
            The running exchange.

        Raises:
            InvalidStateError: The tab already has a send in flight.
        """

        self.refuse_if_sending(tab_id)

        task = asyncio.ensure_future(exchange())
        self._running[tab_id] = task

        return task

    def release(self, tab_id: int, task: asyncio.Task) -> None:
        """
        Forget a tab's send once it has ended.
        """

        if self._running.get(tab_id) is task:
            del self._running[tab_id]

    def cancel(self, tab_id: int) -> bool:
        """
        Cancel a tab's send in flight.

        Returns:
            True when a send was cancelled.
        """

        task = self._running.get(tab_id)

        if task is None or task.done():
            return False

        task.cancel()

        return True

    def cancel_all(self) -> int:
        """
        Cancel every send in flight (the emergency stop).

        Returns:
            How many sends were cancelled.
        """

        return sum(1 for tab_id in list(self._running) if self.cancel(tab_id))

    async def close(self) -> None:
        """
        Cancel every send in flight and wait for them to end.
        """

        tasks = [task for task in self._running.values() if not task.done()]

        for task in tasks:
            task.cancel()

        if tasks:
            await asyncio.gather(*tasks, return_exceptions=True)

        self._running.clear()
