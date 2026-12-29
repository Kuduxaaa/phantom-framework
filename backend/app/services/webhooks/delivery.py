"""
Delivering webhooks (`docs/guides/webhooks.md`, Delivery).

An event a webhook subscribes to becomes one delivery row per webhook
(payload built once, credentials masked). Due deliveries are sent with a
signature over the exact body; a 2xx answer delivers it, anything else
is retried after 1 minute, 5 minutes, 30 minutes, 2 hours and 6 hours,
and then marked failed. Requests go through the guarded client, so a
webhook reaches only the host it was approved for, without redirects.
Each webhook keeps its newest 200 deliveries.
"""

import json
import uuid

from datetime import datetime, timedelta, timezone
from typing import List, Optional, Tuple

import httpx

from cryptography.fernet import InvalidToken
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.agents.providers.transport import guarded_client
from app.config import Settings
from app.core.agents.egress import EgressRule
from app.core.events import Event
from app.core.exceptions import EgressRefusedError
from app.core.webhooks import body_for, payload, signed, webhook_event
from app.models.webhook import Webhook, WebhookDelivery
from app.services.webhooks.email import send_email
from app.services.webhooks.service import KEPT_DELIVERIES, cipher
from app.utils.logger import logger


BACKOFF = (60, 300, 1800, 7200, 21600)
MAX_ATTEMPTS = len(BACKOFF) + 1
TIMEOUT_SECONDS = 10.0
BATCH = 20


def subscribed(webhook: Webhook, kind: str) -> bool:
    """
    Whether a webhook wants this event.
    """

    return bool(webhook.enabled) and kind in (webhook.events or [])


async def enqueue(session: AsyncSession, event: Event) -> int:
    """
    Queue the deliveries of one bus event.

    Returns:
        How many were queued.
    """

    kind = webhook_event(event)

    if kind is None:
        return 0

    hooks = [hook for hook in (await session.execute(select(Webhook).where(Webhook.enabled.is_(True)))).scalars() if subscribed(hook, kind)]
    now = datetime.now(timezone.utc)

    for hook in hooks:
        delivery_id = str(uuid.uuid4())
        session.add(WebhookDelivery(
            webhook_id      = hook.id,
            delivery_id     = delivery_id,
            event           = kind,
            payload         = payload(delivery_id, kind, event),
            next_attempt_at = now,
        ))

    await session.commit()

    for hook in hooks:
        await prune(session, hook.id)

    return len(hooks)


async def prune(session: AsyncSession, webhook_id: int) -> None:
    """
    Keep the newest deliveries of a webhook.
    """

    old = (await session.execute(
        select(WebhookDelivery).where(WebhookDelivery.webhook_id == webhook_id).order_by(WebhookDelivery.id.desc()).offset(KEPT_DELIVERIES)
    )).scalars().all()

    for row in old:
        await session.delete(row)

    if old:
        await session.commit()


def rule_of(webhook: Webhook, refused_ports) -> EgressRule:
    """
    The egress rule of a webhook's approved destination.
    """

    if webhook.mode == 'local':
        return EgressRule('local', webhook.host, webhook.port, refused_ports)

    return EgressRule('remote', refused_ports=refused_ports)


async def attempt(delivery: WebhookDelivery, webhook: Webhook, settings: Settings, refused_ports, transport: Optional[httpx.AsyncBaseTransport] = None) -> None:
    """
    Send one delivery and record the outcome on it. Whatever goes wrong
    counts as a failed attempt: one that raised instead would stay the
    first one due, and nothing behind it would ever be sent.
    """

    now = datetime.now(timezone.utc)

    delivery.attempts += 1

    try:
        code, error = await send(delivery, webhook, settings, refused_ports, transport)

    except EgressRefusedError as refused:
        code, error = None, f'refused: {refused.message}'

    except InvalidToken:
        code, error = None, 'The stored secret cannot be read with the current configuration key'

    except (httpx.HTTPError, OSError) as failure:
        code, error = None, f'{type(failure).__name__}: {failure}'

    except Exception as failure:
        logger.exception('Webhook delivery %s could not be sent', delivery.delivery_id)
        code, error = None, f'{type(failure).__name__}: the delivery could not be prepared or sent'

    finish(delivery, code, error, now)


async def send(delivery: WebhookDelivery, webhook: Webhook, settings: Settings, refused_ports, transport: Optional[httpx.AsyncBaseTransport]) -> Tuple[Optional[int], Optional[str]]:
    """
    Send one delivery.

    Returns:
        The status code answered, None for email, and the error, None
        when it was accepted.
    """

    if webhook.format == 'email':
        password = cipher(settings).decrypt(webhook.smtp_password.encode('ascii')).decode('utf-8') if webhook.smtp_password else None

        return None, await send_email(webhook.url, webhook.mode, rule_of(webhook, refused_ports), webhook.smtp_username, password, list(webhook.email_to or []), delivery.payload)

    body = json.dumps(body_for(webhook.format or 'phantom', delivery.payload), separators=(',', ':'), sort_keys=True).encode('utf-8')
    secret = cipher(settings).decrypt(webhook.secret.encode('ascii')).decode('utf-8')
    headers, _ = signed(secret, body, delivery.event, delivery.delivery_id)

    if webhook.format == 'splunk' and webhook.auth_token:
        headers['Authorization'] = 'Splunk ' + cipher(settings).decrypt(webhook.auth_token.encode('ascii')).decode('utf-8')

    if transport is not None:
        opened = httpx.AsyncClient(transport=transport, timeout=TIMEOUT_SECONDS, follow_redirects=False)

    else:
        opened = guarded_client(webhook.url, rule_of(webhook, refused_ports), TIMEOUT_SECONDS)

    async with opened as client:
        response = await client.post(webhook.url, content=body, headers=headers)

    accepted = 200 <= response.status_code < 300

    return response.status_code, None if accepted else f'answered {response.status_code}'


def finish(delivery: WebhookDelivery, code: Optional[int], error: Optional[str], now: datetime) -> None:
    """
    Record an attempt: delivered, retried later, or failed for good.
    """

    delivery.response_code = code

    if error is None:
        delivery.status = 'delivered'
        delivery.delivered_at = now
        delivery.next_attempt_at = None
        delivery.error = None

        return

    delivery.error = error[:300]

    if delivery.attempts >= MAX_ATTEMPTS:
        delivery.status = 'failed'
        delivery.next_attempt_at = None

    else:
        delivery.status = 'pending'
        delivery.next_attempt_at = now + timedelta(seconds=BACKOFF[delivery.attempts - 1])


async def send_due(session: AsyncSession, settings: Settings, refused_ports, transport: Optional[httpx.AsyncBaseTransport] = None) -> int:
    """
    Send the deliveries that are due.

    Returns:
        How many were attempted.
    """

    now = datetime.now(timezone.utc)
    due: List[WebhookDelivery] = list((await session.execute(
        select(WebhookDelivery).where(WebhookDelivery.status == 'pending', WebhookDelivery.next_attempt_at <= now).order_by(WebhookDelivery.next_attempt_at).limit(BATCH)
    )).scalars())

    for delivery in due:
        webhook = await session.get(Webhook, delivery.webhook_id)

        if webhook is None:
            continue

        if not webhook.enabled and delivery.event != 'ping':
            delivery.next_attempt_at = now + timedelta(seconds=BACKOFF[0])

            continue

        await attempt(delivery, webhook, settings, refused_ports, transport)
        await session.commit()

    await session.commit()

    return len(due)
