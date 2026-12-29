"""
The webhook loop (`docs/guides/webhooks.md`): queue deliveries for the
events webhooks subscribe to, and send whatever is due every few
seconds (at once after an event or a user action). Events no webhook
can carry (traffic, progress, logs) are skipped before any database
work.
"""

import asyncio

from typing import Any

from app.core.webhooks import webhook_event
from app.services.webhooks.delivery import enqueue, send_due
from app.utils.logger import logger


TICK_SECONDS = 5.0


def refused_ports(container: Any) -> frozenset:
    """
    Phantom's own API and proxy ports, which no webhook may target.
    """

    state = getattr(getattr(container, 'providers', None), 'state', None)

    return state.refused_ports() if state is not None else frozenset()


async def send_now(container: Any) -> None:
    """
    Send what is due.
    """

    async with container.session_factory() as session:
        await send_due(session, container.settings, refused_ports(container), getattr(container, 'webhook_transport', None))


async def follow_webhooks(container: Any) -> None:
    """
    Queue and send deliveries until cancelled.
    """

    wake = asyncio.Event()
    container.webhook_wake = wake

    async def sender() -> None:
        while True:
            wake.clear()

            try:
                await send_now(container)

            except asyncio.CancelledError:
                raise

            except Exception:
                logger.warning('Webhook deliveries could not be sent', exc_info=True)

            try:
                await asyncio.wait_for(wake.wait(), TICK_SECONDS)

            except asyncio.TimeoutError:
                pass

    loop = asyncio.get_running_loop().create_task(sender())
    subscription = container.bus.subscribe()

    try:
        async for event in subscription:
            if webhook_event(event) is None:
                continue

            try:
                async with container.session_factory() as session:
                    if await enqueue(session, event):
                        wake.set()

            except asyncio.CancelledError:
                raise

            except Exception:
                logger.warning('A webhook event could not be queued', exc_info=True)

    finally:
        loop.cancel()
        subscription.close()

        try:
            await loop

        except asyncio.CancelledError:
            pass
