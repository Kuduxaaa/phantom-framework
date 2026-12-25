"""
A scope that follows the workspace while a job runs.

A scan is given its bounds when it starts. `LiveScope` stands in for
them and is replaced whenever the user changes the scope, so a host
excluded half way is left alone from the next request on.
"""

import asyncio

from typing import Any, Awaitable, Callable

from app.core.events import EventBus
from app.core.scope import ScopePolicy
from app.utils.logger import logger


SCOPE_EVENTS = frozenset({'workspace.updated', 'scope.expired'})


class LiveScope:
    """
    The scope in effect now, usable wherever a `ScopePolicy` is.
    """

    def __init__(self, policy: ScopePolicy):
        self.policy = policy

    def __getattr__(self, name: str) -> Any:
        return getattr(self.policy, name)


async def follow(bus: EventBus, reread: Callable[[], Awaitable[None]]) -> None:
    """
    Call `reread` at once and whenever the workspace's scope may have
    changed, until cancelled. Events lost to a full inbox count as a change.
    """

    subscription = bus.subscribe()
    dropped = 0

    async def renew() -> None:
        try:
            await reread()

        except Exception:
            logger.warning('Could not read the changed scope for a running scan', exc_info=True)

    try:
        await renew()

        async for event in subscription:
            if event.type not in SCOPE_EVENTS and subscription.dropped == dropped:
                continue

            dropped = subscription.dropped
            await renew()

    finally:
        subscription.close()


async def ended(task: asyncio.Task) -> None:
    """
    Cancel a follower and wait for it.
    """

    task.cancel()
    await asyncio.gather(task, return_exceptions=True)
