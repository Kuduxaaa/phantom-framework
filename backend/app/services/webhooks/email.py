"""
Email deliveries of webhooks (`docs/guides/webhooks.md`, Email).

A webhook in the `email` format sends each event as one message through
the user's SMTP server: `smtps://host:465` (TLS from the start) or
`smtp://host:587` (STARTTLS, required unless the server is on this
machine or the local network). The server address is checked like any
other destination before connecting: cloud metadata and other
non-routable addresses and Phantom's own ports are refused, and a local
server needs the user's confirmation. The subject is the event's one
line; the body adds the masked payload as JSON.
"""

import asyncio
import json
import smtplib
import ssl

from email.message import EmailMessage
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlsplit

from app.core.agents.egress import EgressRule, check_address, literal_address
from app.core.exceptions import EgressRefusedError, InvalidValueError
from app.core.webhooks import headline


SCHEMES = {'smtp': 587, 'smtps': 465}
TIMEOUT_SECONDS = 15.0


def smtp_endpoint(url: str) -> Tuple[str, str, int]:
    """
    Scheme, host and port of an SMTP address.

    Raises:
        InvalidValueError: Not smtp:// or smtps:// with a host.
    """

    parts = urlsplit(url.strip())
    scheme = (parts.scheme or '').lower()
    host = (parts.hostname or '').lower()

    if scheme not in SCHEMES or not host or parts.path not in ('', '/') or parts.query or parts.fragment:
        raise InvalidValueError('An email webhook needs an smtps://host:465 or smtp://host:587 address', details={'field': 'url'})

    try:
        port = parts.port or SCHEMES[scheme]

    except ValueError:
        raise InvalidValueError('The port is not valid', details={'field': 'url'}) from None

    return scheme, host, port


async def resolve_checked(host: str, port: int, rule: EgressRule) -> None:
    """
    Resolve the server and check every address it has.

    Raises:
        EgressRefusedError: An address is refused.
    """

    literal = literal_address(host)
    addresses = [literal] if literal is not None else [info[4][0] for info in await asyncio.get_running_loop().getaddrinfo(host, port)]

    for address in addresses:
        check_address(address, port, rule)


def message(sender: str, recipients: List[str], body: Dict[str, Any]) -> EmailMessage:
    """
    The email of one delivery.
    """

    mail = EmailMessage()
    mail['Subject'] = ' '.join(headline(body).split())[:200]
    mail['From'] = sender
    mail['To'] = ', '.join(recipients)
    mail['X-Phantom-Event'] = str(body.get('type') or '')
    mail['X-Phantom-Delivery'] = str(body.get('id') or '')
    mail.set_content(f'{headline(body)}\n\n{json.dumps(body, indent=2, sort_keys=True, default=str)}\n')

    return mail


def _send(scheme: str, host: str, port: int, username: Optional[str], password: Optional[str], local: bool, mail: EmailMessage) -> None:
    """
    Send one message (blocking).
    """

    context = ssl.create_default_context()

    if scheme == 'smtps':
        client: smtplib.SMTP = smtplib.SMTP_SSL(host, port, timeout=TIMEOUT_SECONDS, context=context)

    else:
        client = smtplib.SMTP(host, port, timeout=TIMEOUT_SECONDS)

    with client:
        client.ehlo()

        if scheme == 'smtp':
            if client.has_extn('starttls'):
                client.starttls(context=context)
                client.ehlo()

            elif not local:
                raise smtplib.SMTPException('the server does not offer STARTTLS; use smtps:// or a server that encrypts')

        if username and password:
            client.login(username, password)

        client.send_message(mail)


async def send_email(url: str, mode: str, port_rule: EgressRule, username: Optional[str], password: Optional[str], recipients: List[str], body: Dict[str, Any]) -> Optional[str]:
    """
    Deliver one event by email.

    Returns:
        None when the server accepted it, else the error to record.
    """

    try:
        scheme, host, port = smtp_endpoint(url)
        await resolve_checked(host, port, port_rule)

    except (InvalidValueError, EgressRefusedError) as refused:
        return f'refused: {refused.message}'

    except OSError as error:
        return f'{type(error).__name__}: {error}'[:300]

    sender = username if username and '@' in username else 'Phantom <phantom@localhost>'

    try:
        await asyncio.to_thread(_send, scheme, host, port, username, password, mode == 'local', message(sender, recipients, body))

    except (smtplib.SMTPException, OSError, ssl.SSLError) as error:
        return f'{type(error).__name__}: {error}'[:300]

    return None
