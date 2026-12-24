"""
Managing outgoing webhooks (`docs/guides/webhooks.md`).

A webhook's URL goes through the same checks as a model provider's
endpoint: http(s) only, cloud metadata and other non-routable addresses
refused, Phantom's own ports refused, and a loopback or private address
only after the user confirms that exact host and port. A remote URL must
use https, since payloads leave the machine. The signing secret is
generated here, encrypted with the configuration key, and shown once.
"""

import uuid

from datetime import datetime, timezone
from typing import FrozenSet, List, Optional, Tuple
from urllib.parse import urlsplit

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import Settings
import re

from app.core.agents.egress import LOCAL_CLASSES, classify, literal_address
from app.core.config_key import config_fernet
from app.core.exceptions import InvalidValueError, NotFoundError
from app.core.webhooks import EVENTS, new_secret
from app.mcp.guards import is_loopback
from app.models.webhook import Webhook, WebhookDelivery
from app.schemas.webhook import DeliveryRead, WebhookCreate, WebhookRead, WebhookSecret, WebhookUpdate
from app.services.providers.validation import Authorised, checked_endpoint
from app.services.webhooks.email import smtp_endpoint


EMAIL = re.compile(r'^[^@\s]+@[^@\s]+\.[^@\s]+$')

KEPT_DELIVERIES = 200


def cipher(settings: Settings):
    """
    The configuration key's cipher.
    """

    secret = settings.PHANTOM_CONFIG_KEY

    return config_fernet(secret.get_secret_value() if secret else None, settings.CONFIG_KEY_FILE)


def is_local(host: str) -> bool:
    """
    A loopback name or a literal loopback or private address: a
    destination on this machine or its network, which needs the user's
    confirmation. Any other name is remote.
    """

    address = literal_address(host)

    return is_loopback(host) or (address is not None and classify(address) in LOCAL_CLASSES)


def checked_url(url: str, confirmed: bool, refused_ports: FrozenSet[int], current: Optional[Authorised] = None) -> Authorised:
    """
    A webhook URL checked like a provider endpoint; remote ones must be
    https.

    Raises:
        InvalidValueError: Refused, with the reason.
    """

    url = url.strip()
    parts = urlsplit(url)
    host = (parts.hostname or '').lower()

    if parts.fragment:
        raise InvalidValueError('A webhook URL cannot carry a fragment', details={'field': 'url'})

    mode = 'local' if host and is_local(host) else 'remote'
    base = url.split('?', 1)[0]
    endpoint = checked_endpoint(base, mode, confirmed, refused_ports, current)

    if mode == 'remote' and parts.scheme.lower() != 'https':
        raise InvalidValueError('A webhook to another machine must use https', details={'field': 'url', 'reason': 'https_required'})

    return Authorised(url, endpoint.mode, endpoint.host, endpoint.port)


class WebhookService:
    """
    The user's webhooks and their delivery log.
    """

    def __init__(self, session: AsyncSession, settings: Settings, refused_ports: FrozenSet[int]):
        self.session = session
        self.settings = settings
        self.refused_ports = refused_ports

    async def get(self, webhook_id: int) -> Webhook:
        webhook = await self.session.get(Webhook, webhook_id)

        if webhook is None:
            raise NotFoundError('Webhook', webhook_id)

        return webhook

    async def read(self, webhook: Webhook) -> WebhookRead:
        """
        A webhook with its delivered and failing counts.
        """

        counts = dict((await self.session.execute(
            select(WebhookDelivery.status, func.count()).where(WebhookDelivery.webhook_id == webhook.id).group_by(WebhookDelivery.status)
        )).all())

        return WebhookRead(
            id         = webhook.id,
            name       = webhook.name,
            url        = webhook.url,
            mode       = webhook.mode,
            format     = webhook.format or 'phantom',
            email_to   = webhook.email_to,
            events     = list(webhook.events or []),
            enabled    = webhook.enabled,
            delivered  = counts.get('delivered', 0),
            failing    = counts.get('failed', 0),
            created_at = webhook.created_at,
            updated_at = webhook.updated_at,
        )

    async def list(self) -> List[WebhookRead]:
        rows = (await self.session.execute(select(Webhook).order_by(Webhook.name, Webhook.id))).scalars()

        return [await self.read(row) for row in rows]

    @staticmethod
    def events(values: List[str]) -> List[str]:
        """
        Known event names, deduplicated.

        Raises:
            InvalidValueError: An unknown event.
        """

        unknown = sorted(set(values) - set(EVENTS))

        if unknown:
            raise InvalidValueError(f'Unknown events: {", ".join(unknown)}', details={'field': 'events', 'known': sorted(EVENTS)})

        return sorted(set(values))

    def sealed(self, secret: str) -> str:
        return cipher(self.settings).encrypt(secret.encode('utf-8')).decode('ascii')

    def opened(self, webhook: Webhook) -> str:
        return cipher(self.settings).decrypt(webhook.secret.encode('ascii')).decode('utf-8')

    def email_endpoint(self, payload: WebhookCreate) -> Authorised:
        """
        An SMTP address, checked like any destination; recipients needed.

        Raises:
            InvalidValueError: Refused, with the reason.
        """

        scheme, host, port = smtp_endpoint(payload.url)
        local = is_local(host)

        if not payload.email_to or any(not EMAIL.match(item.strip()) for item in payload.email_to):
            raise InvalidValueError('An email webhook needs up to ten valid recipient addresses', details={'field': 'email_to'})

        if local and not payload.local_confirmed:
            raise InvalidValueError(f'Confirm that Phantom may connect to {host}:{port}', details={'field': 'local_confirmed', 'host': host, 'port': port})

        if local and port in self.refused_ports:
            raise InvalidValueError("A webhook cannot use Phantom's own API or proxy port", details={'field': 'url', 'reason': 'own_port'})

        literal = literal_address(host)

        if literal is not None and classify(literal) not in LOCAL_CLASSES | {'public'}:
            raise InvalidValueError(f'{host} is not an address a webhook may reach', details={'field': 'url'})

        return Authorised(f'{scheme}://{host}:{port}', 'local' if local else 'remote', host if local else None, port if local else None)

    async def create(self, payload: WebhookCreate) -> WebhookSecret:
        if payload.format == 'splunk' and not (payload.auth_token or '').strip():
            raise InvalidValueError('A Splunk webhook needs the HTTP Event Collector token', details={'field': 'auth_token'})

        endpoint = self.email_endpoint(payload) if payload.format == 'email' else checked_url(payload.url, payload.local_confirmed, self.refused_ports)
        secret = new_secret()

        webhook = Webhook(
            name      = payload.name.strip(),
            url       = endpoint.base_url,
            mode      = endpoint.mode,
            host      = endpoint.host,
            port      = endpoint.port,
            format    = payload.format,
            events    = self.events(payload.events),
            secret    = self.sealed(secret),
            email_to  = [item.strip() for item in payload.email_to] if payload.format == 'email' else None,
            smtp_username = (payload.smtp_username or '').strip() or None if payload.format == 'email' else None,
            smtp_password = self.sealed(payload.smtp_password) if payload.format == 'email' and payload.smtp_password else None,
            auth_token    = self.sealed(payload.auth_token.strip()) if payload.format == 'splunk' else None,
        )

        self.session.add(webhook)
        await self.session.commit()
        await self.session.refresh(webhook)

        return WebhookSecret(webhook=await self.read(webhook), secret=secret)

    async def update(self, webhook_id: int, payload: WebhookUpdate) -> WebhookRead:
        webhook = await self.get(webhook_id)

        if payload.format is not None and payload.format != webhook.format and {'email', 'splunk'} & {payload.format, webhook.format}:
            raise InvalidValueError('Email and Splunk webhooks keep their format; create a new webhook', details={'field': 'format'})

        if payload.url is not None and webhook.format == 'email':
            raise InvalidValueError('To change the SMTP server, create a new email webhook', details={'field': 'url'})

        if payload.url is not None:
            current = Authorised(webhook.url, webhook.mode, webhook.host, webhook.port)
            endpoint = checked_url(payload.url, payload.local_confirmed, self.refused_ports, current)
            webhook.url, webhook.mode, webhook.host, webhook.port = endpoint.base_url, endpoint.mode, endpoint.host, endpoint.port

        if payload.name is not None:
            webhook.name = payload.name.strip()

        if payload.format is not None:
            webhook.format = payload.format

        if payload.events is not None:
            webhook.events = self.events(payload.events)

        if payload.enabled is not None:
            webhook.enabled = payload.enabled

        webhook.updated_at = datetime.now(timezone.utc)

        await self.session.commit()
        await self.session.refresh(webhook)

        return await self.read(webhook)

    async def rotate(self, webhook_id: int) -> WebhookSecret:
        """
        A new signing secret; the old one stops working at once.
        """

        webhook = await self.get(webhook_id)
        secret = new_secret()
        webhook.secret = self.sealed(secret)
        webhook.updated_at = datetime.now(timezone.utc)

        await self.session.commit()
        await self.session.refresh(webhook)

        return WebhookSecret(webhook=await self.read(webhook), secret=secret)

    async def delete(self, webhook_id: int) -> None:
        await self.session.delete(await self.get(webhook_id))
        await self.session.commit()

    async def deliveries(self, webhook_id: int, limit: int = 50) -> List[DeliveryRead]:
        await self.get(webhook_id)

        rows = (await self.session.execute(
            select(WebhookDelivery).where(WebhookDelivery.webhook_id == webhook_id).order_by(WebhookDelivery.id.desc()).limit(limit)
        )).scalars()

        return [DeliveryRead.model_validate(row, from_attributes=True) for row in rows]

    async def redeliver(self, webhook_id: int, delivery_pk: int) -> DeliveryRead:
        """
        Send a delivery again now, with the same delivery id (a receiver
        that already processed it can recognise it).
        """

        delivery = await self.session.get(WebhookDelivery, delivery_pk)

        if delivery is None or delivery.webhook_id != webhook_id:
            raise NotFoundError('Delivery', delivery_pk)

        delivery.status = 'pending'
        delivery.next_attempt_at = datetime.now(timezone.utc)
        delivery.error = None

        await self.session.commit()
        await self.session.refresh(delivery)

        return DeliveryRead.model_validate(delivery, from_attributes=True)

    async def ping(self, webhook_id: int) -> DeliveryRead:
        """
        Queue a `ping` delivery to check the receiver and its signature
        check.
        """

        webhook = await self.get(webhook_id)
        delivery_id = str(uuid.uuid4())
        now = datetime.now(timezone.utc)

        delivery = WebhookDelivery(
            webhook_id      = webhook.id,
            delivery_id     = delivery_id,
            event           = 'ping',
            payload         = {'id': delivery_id, 'type': 'ping', 'created_at': now.isoformat(), 'data': {'webhook': webhook.name}},
            next_attempt_at = now,
        )

        self.session.add(delivery)
        await self.session.commit()
        await self.session.refresh(delivery)

        return DeliveryRead.model_validate(delivery, from_attributes=True)


def keep_newest(rows: List[Tuple[int]], limit: int = KEPT_DELIVERIES) -> List[int]:
    """
    Ids of deliveries past the newest `limit`, to delete.
    """

    return [row[0] for row in rows[limit:]]
