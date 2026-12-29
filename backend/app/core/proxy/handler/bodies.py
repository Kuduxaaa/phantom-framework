"""
Body handling inside a CONNECT tunnel.

Relaying request and response bodies in their original framing, reading a
body ahead (bounded by the body limit) so it can be held in intercept, and
sending a held body afterwards: either its replacement or the buffered part
followed by the unread rest.
"""

import asyncio

from typing import Optional

from app.core.proxy.capture import CapturedExchange, Headers
from app.core.proxy.constants import BUFFER_SIZE
from app.core.proxy.framing import BufferedBody, Framing, chunk, content_length, header_has
from app.core.proxy.handler.wire import Tap, read_trailers, relay_chunked, relay_length


async def buffer_body(reader: asyncio.StreamReader, headers: Headers, framing: Framing, limit: int) -> BufferedBody:
    """
    Read a body ahead, up to the body limit, so it can be held.

    Args:
        reader: Stream positioned at the body.
        headers: Message headers.
        framing: How the body is delimited.
        limit: Body limit in bytes.

    Returns:
        The buffered body; incomplete when it exceeds the limit.

    Raises:
        ValueError: On a malformed chunk size.
        asyncio.IncompleteReadError: If the stream ends early.
    """

    if framing == 'chunked':
        data = bytearray()

        while True:
            size_line = await reader.readline()
            chunk_size = int(size_line.split(b';', 1)[0].strip(), 16)

            if chunk_size == 0:
                trailers = await read_trailers(reader)

                return BufferedBody('chunked', bytes(data), trailers=trailers)

            if chunk_size < 0:
                raise ValueError('negative chunk size')

            if len(data) + chunk_size > limit:
                part = await reader.readexactly(limit - len(data))
                data.extend(part)

                return BufferedBody('chunked', bytes(data), complete=False, remaining=chunk_size - len(part))

            block = await reader.readexactly(chunk_size + 2)
            data.extend(block[:-2])

    if framing == 'length':
        length = content_length(headers)
        data = await reader.readexactly(min(length, limit))

        return BufferedBody('length', data, complete=length <= limit, remaining=length - len(data))

    if framing == 'close':
        data = bytearray()

        while len(data) <= limit:
            block = await reader.read(BUFFER_SIZE)

            if not block:
                return BufferedBody('close', bytes(data))

            data.extend(block)

        return BufferedBody('close', bytes(data), complete=False)

    return BufferedBody('none')


async def send_body(
    reader:      asyncio.StreamReader,
    writer:      asyncio.StreamWriter,
    buffered:    BufferedBody,
    replacement: Optional[bytes],
    tap,
) -> bool:
    """
    Send a held body: the replacement, or the buffered part followed by
    the rest of the original body in its original framing.

    Args:
        reader: Stream still holding the unread rest of the body.
        writer: Destination writer.
        buffered: Body read ahead.
        replacement: New body (framed by Content-Length), or None.
        tap: Callback receiving the body bytes that are sent.

    Returns:
        False when the body was delimited by connection close.
    """

    if replacement is not None:
        if replacement:
            tap(replacement)
            writer.write(replacement)

        return True

    if buffered.data:
        tap(buffered.data)
        writer.write(chunk(buffered.data) if buffered.framing == 'chunked' else buffered.data)

    if buffered.framing == 'chunked':
        if not buffered.complete:
            writer.write(b'%x\r\n' % buffered.remaining)
            await relay_length(reader, writer, buffered.remaining, tap)
            writer.write(await reader.readexactly(2))

            return await relay_chunked(reader, writer, tap)

        writer.write(b'0\r\n')
        writer.writelines(buffered.trailers)
        writer.write(b'\r\n')

        return True

    if buffered.framing == 'length':
        await relay_length(reader, writer, buffered.remaining, tap)

        return True

    if buffered.framing == 'close':
        while not buffered.complete:
            block = await reader.read(BUFFER_SIZE)

            if not block:
                break

            tap(block)
            writer.write(block)
            await writer.drain()

        return False

    return True


async def relay_body(
    reader:   asyncio.StreamReader,
    writer:   asyncio.StreamWriter,
    headers:  Headers,
    exchange: CapturedExchange,
) -> bool:
    """
    Relay a response body framed by chunked encoding, length or close.

    Args:
        reader: Upstream stream.
        writer: Client writer.
        headers: Response headers.
        exchange: Exchange receiving a copy of the body.

    Returns:
        False if the body was delimited by connection close.
    """

    if header_has(headers, 'transfer-encoding', 'chunked'):
        return await relay_chunked(reader, writer, exchange.response.feed)

    length = content_length(headers, default=-1)

    if length >= 0:
        await relay_length(reader, writer, length, exchange.response.feed)

        return True

    while True:
        block = await reader.read(BUFFER_SIZE)

        if not block:
            return False

        exchange.response.feed(block)
        writer.write(block)
        await writer.drain()


async def relay_request_body(
    reader:  asyncio.StreamReader,
    writer:  asyncio.StreamWriter,
    headers: Headers,
    tap:     Tap,
) -> None:
    """
    Relay a request body framed by chunked encoding or Content-Length.

    The body is streamed in blocks, so a large upload never has to fit in
    memory; only the capped copy in the exchange is kept.

    Args:
        reader: Decrypted client stream.
        writer: Upstream writer.
        headers: Request headers.
        tap: Callback receiving the body bytes.
    """

    if header_has(headers, 'transfer-encoding', 'chunked'):
        await relay_chunked(reader, writer, tap)
        await writer.drain()

        return

    await relay_length(reader, writer, content_length(headers), tap)
