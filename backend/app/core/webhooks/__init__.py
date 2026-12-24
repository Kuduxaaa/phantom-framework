"""
Outgoing webhooks (`docs/guides/webhooks.md`): the events they carry,
how deliveries are signed, and what a payload contains.
"""

import hashlib
import hmac
import secrets
import time

from datetime import datetime, timezone
from typing import Any, Dict, Optional, Tuple

from app.core.events import Event
from app.core.redaction import redact_data


EVENTS: Dict[str, str] = {
    'finding.created':         'A finding was recorded',
    'finding.updated':         'A finding changed (state, severity, details)',
    'finding.deleted':         'A finding was deleted',
    'scan.completed':          'A scan finished',
    'report.updated':          'A report changed (status, sections, approval)',
    'vault.scope_change':      'A workspace\'s scope changed',
    'vault.testing_suspended': 'Active testing was suspended in a workspace',
    'engagement.updated':      'A workspace\'s engagement rules changed',
    'bounty.updated':          'A bounty program was refreshed',
}
"""
The events a webhook can subscribe to: stable, documented names. Live
interface events (traffic, progress, logs) are never sent.
"""

SIGNATURE_HEADER = 'Phantom-Signature'
EVENT_HEADER = 'Phantom-Event'
DELIVERY_HEADER = 'Phantom-Delivery'
TOLERANCE_SECONDS = 300


def webhook_event(event: Event) -> Optional[str]:
    """
    The webhook event a bus event stands for, if any.
    """

    if event.type == 'scan.updated':
        return 'scan.completed' if str((event.data or {}).get('status', '')).lower() == 'completed' else None

    return event.type if event.type in EVENTS else None


def new_secret() -> str:
    """
    A signing secret, shown to the user once.
    """

    return 'whsec_' + secrets.token_urlsafe(32)


def signature(secret: str, timestamp: int, body: bytes) -> str:
    """
    The `Phantom-Signature` value: `t=<unix seconds>,v1=<hex HMAC-SHA256
    of "<t>.<body>" with the secret>`.
    """

    digest = hmac.new(secret.encode('utf-8'), f'{timestamp}.'.encode('ascii') + body, hashlib.sha256).hexdigest()

    return f't={timestamp},v1={digest}'


def verify(secret: str, header: str, body: bytes, now: Optional[float] = None, tolerance: int = TOLERANCE_SECONDS) -> bool:
    """
    How a receiver checks a delivery: the signature matches and its time
    is within the tolerance (replays of old deliveries fail). Receivers
    should also drop a `Phantom-Delivery` id they have seen.
    """

    parts = dict(item.split('=', 1) for item in header.split(',') if '=' in item)

    try:
        timestamp = int(parts.get('t', ''))

    except ValueError:
        return False

    if abs((now if now is not None else time.time()) - timestamp) > tolerance:
        return False

    expected = signature(secret, timestamp, body).split('v1=', 1)[1]

    return hmac.compare_digest(expected, parts.get('v1', ''))


def payload(delivery_id: str, kind: str, event: Event) -> Dict[str, Any]:
    """
    What a delivery carries: its id, the event, when, the vault and the
    event data with credentials masked.
    """

    return {
        'id':         delivery_id,
        'type':       kind,
        'created_at': datetime.fromtimestamp(event.ts, timezone.utc).isoformat(),
        'vault_id':   event.vault_id,
        'data':       redact_data(event.data or {}),
    }


FORMATS = ('phantom', 'slack', 'teams', 'discord')


def headline(body: Dict[str, Any]) -> str:
    """
    One line for a chat: the event, the vault and what it is about (title,
    name, status, severity, as the event carries them), already masked.
    """

    data = body.get('data') or {}
    subject = next((str(data[key]) for key in ('title', 'name', 'host', 'target') if data.get(key)), '')
    details = ', '.join(f'{key} {data[key]}' for key in ('severity', 'status', 'state') if data.get(key) not in (None, ''))
    where = f' in workspace {body["vault_id"]}' if body.get('vault_id') is not None else ''
    text = f'Phantom · {body.get("type")}{where}'

    if subject:
        text += f': {subject[:200]}'

    if details:
        text += f' ({details})'

    return text


def body_for(format: str, body: Dict[str, Any]) -> Dict[str, Any]:
    """
    What is posted: Phantom's payload, the chat message the service
    expects (Slack and Teams read `text`, Discord reads `content`), or a
    Splunk HTTP Event Collector event wrapping the payload.
    """

    if format == 'slack' or format == 'teams':
        return {'text': headline(body)}

    if format == 'discord':
        return {'content': headline(body)[:2000]}

    if format == 'splunk':
        return {'time': splunk_time(body), 'source': 'phantom', 'sourcetype': 'phantom:event', 'event': body}

    return body


def splunk_time(body: Dict[str, Any]) -> float:
    """
    The event's time in epoch seconds, for Splunk's `time` field.
    """

    try:
        return round(datetime.fromisoformat(str(body.get('created_at'))).timestamp(), 3)

    except ValueError:
        return round(time.time(), 3)


def signed(secret: str, body: bytes, kind: str, delivery_id: str, now: Optional[float] = None) -> Tuple[Dict[str, str], int]:
    """
    The headers of one attempt.
    """

    timestamp = int(now if now is not None else time.time())

    return {
        'Content-Type':   'application/json',
        'User-Agent':     'Phantom-Webhooks/1',
        SIGNATURE_HEADER: signature(secret, timestamp, body),
        EVENT_HEADER:     kind,
        DELIVERY_HEADER:  delivery_id,
    }, timestamp
