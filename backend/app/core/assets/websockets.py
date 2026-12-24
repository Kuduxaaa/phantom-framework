"""
WebSocket handshakes (`docs/guides/assets.md`, "Find WebSockets").

One upgrade request per path on a web service: `GET` with `Upgrade:
websocket`, a fresh `Sec-WebSocket-Key` and version 13. A path counts as
a WebSocket only when the answer is `101 Switching Protocols` with the
`Sec-WebSocket-Accept` the key requires, so a server that answers every
path with 101 by mistake, or a proxy that echoes headers, is not taken
for one. The connection is closed right after the answer: no frame is
ever sent. TLS is not verified, as for certificates, so self-signed
services are read too.
"""

import asyncio
import base64
import hashlib
import os
import ssl

from dataclasses import dataclass
from typing import Dict, Optional, Tuple

from app.core.scope_patterns import netloc


TIMEOUT = 6.0

MAX_HEAD = 8192

GUID = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11'

PATHS: Tuple[str, ...] = (
    '/',
    '/ws',
    '/websocket',
    '/socket',
    '/socket.io/?EIO=4&transport=websocket',
    '/graphql',
    '/cable',
    '/hub',
    '/realtime',
)


@dataclass
class Handshake:
    """
    What a service answered to one upgrade request.

    Attributes:
        status: The status code, or 0 when nothing readable came back.
        upgraded: 101 with the right accept value.
        protocol: The subprotocol it chose, if any.
        server: Its Server header, if any.
    """

    status:   int
    upgraded: bool = False
    protocol: Optional[str] = None
    server:   Optional[str] = None


def accept_for(key: str) -> str:
    """
    The `Sec-WebSocket-Accept` value a key requires (RFC 6455, 4.2.2).
    """

    return base64.b64encode(hashlib.sha1((key + GUID).encode('ascii')).digest()).decode('ascii')


def request(host_header: str, path: str, key: str) -> bytes:
    lines = [
        f'GET {path} HTTP/1.1',
        f'Host: {host_header}',
        'Upgrade: websocket',
        'Connection: Upgrade',
        f'Sec-WebSocket-Key: {key}',
        'Sec-WebSocket-Version: 13',
        'User-Agent: Phantom',
        '',
        '',
    ]

    return '\r\n'.join(lines).encode('ascii')


def parse(head: bytes, key: str) -> Handshake:
    """
    The status line and headers of an answer.
    """

    text = head.decode('latin-1')
    first, _sep, rest = text.partition('\r\n')
    parts = first.split(' ', 2)

    try:
        status = int(parts[1]) if len(parts) > 1 and parts[0].startswith('HTTP/') else 0

    except ValueError:
        status = 0

    headers: Dict[str, str] = {}

    for line in rest.split('\r\n'):
        name, sep, value = line.partition(':')

        if sep:
            headers[name.strip().lower()] = value.strip()

    upgraded = status == 101 and headers.get('upgrade', '').lower() == 'websocket' and headers.get('sec-websocket-accept') == accept_for(key)

    return Handshake(status=status, upgraded=upgraded, protocol=headers.get('sec-websocket-protocol') or None, server=headers.get('server') or None)


async def handshake(address: str, port: int, tls: bool, host: str, path: str) -> Handshake:
    """
    Send one upgrade request and read the answer's head.
    """

    context = None

    if tls:
        context = ssl.create_default_context()
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE

    key = base64.b64encode(os.urandom(16)).decode('ascii')
    host_header = netloc('https' if tls else 'http', host, port)

    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(address, port, ssl=context, server_hostname=(host if tls and host != address else None)),
            timeout=TIMEOUT,
        )

    except (OSError, TimeoutError, ssl.SSLError):
        return Handshake(status=0)

    try:
        writer.write(request(host_header, path, key))
        await writer.drain()
        head = await asyncio.wait_for(reader.readuntil(b'\r\n\r\n'), timeout=TIMEOUT)

        return parse(head[:MAX_HEAD], key)

    except (OSError, TimeoutError, ssl.SSLError, asyncio.IncompleteReadError, asyncio.LimitOverrunError):
        return Handshake(status=0)

    finally:
        writer.close()
