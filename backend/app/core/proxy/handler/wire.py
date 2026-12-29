"""
Low-level HTTP/1.x stream helpers used inside a CONNECT tunnel.

Reading start lines and header blocks, relaying fixed-length and chunked
bodies with their trailers, piping bytes after a protocol switch, and the
verbose header log.
"""

import asyncio
import re

from typing import Callable, List, Optional, Tuple

from app.core.proxy.capture import Headers
from app.core.proxy.constants import BUFFER_SIZE
from app.core.proxy.handler.base import logger


Tap = Callable[[bytes], None]

CHUNK_SIZE = re.compile(rb'[0-9A-Fa-f]{1,16}')


async def read_headers(reader: asyncio.StreamReader) -> Tuple[List[bytes], Headers]:
    """
    Read a header block up to the blank line.

    Args:
        reader: Stream positioned after the start line.

    Returns:
        Raw header lines and parsed (name, value) pairs.
    """

    raw: List[bytes] = []
    parsed: Headers = []

    while True:
        line = await reader.readline()

        if not line or line == b'\r\n':
            return raw, parsed

        raw.append(line)
        name, _, value = line.decode('latin-1').partition(':')
        parsed.append((name.strip(), value.strip()))


def split_request_line(line: bytes) -> Tuple[str, str, Optional[str]]:
    """
    Split an HTTP request line.

    Args:
        line: Raw request line.

    Returns:
        Method, target and version (version may be None).
    """

    parts = line.decode('latin-1').strip().split(' ')
    method = parts[0] if parts else 'GET'
    target = parts[1] if len(parts) > 1 else '/'
    version = parts[2] if len(parts) > 2 else None

    return method, target, version


def status_code(line: bytes) -> int:
    """
    Extract the status code from a status line.

    Args:
        line: Raw status line.

    Returns:
        Status code, or 0 if it cannot be parsed.
    """

    try:
        return int(line.decode('latin-1').split(' ', 2)[1])

    except (IndexError, ValueError):
        return 0


async def relay_length(reader: asyncio.StreamReader, writer: asyncio.StreamWriter, remaining: int, tap) -> None:
    """
    Relay a fixed number of body bytes in blocks, no faster than the
    destination takes them.

    Args:
        reader: Source stream.
        writer: Destination writer.
        remaining: Bytes to relay.
        tap: Callback receiving every block.

    Raises:
        asyncio.IncompleteReadError: If the source ends early.
    """

    while remaining > 0:
        block = await reader.read(min(BUFFER_SIZE, remaining))

        if not block:
            raise asyncio.IncompleteReadError(b'', remaining)

        tap(block)
        writer.write(block)
        remaining -= len(block)

        await writer.drain()


async def read_chunk_size(reader: asyncio.StreamReader) -> Tuple[bytes, int]:
    """
    Read the line that starts a chunk.

    Only plain hexadecimal digits are accepted: a size another party reads
    differently (`0x5`, `+5`, `1_0`) would put the end of the body in two
    places, and the rest would pass for a request of its own.

    Returns:
        The raw line and the size it states.

    Raises:
        ValueError: The size is malformed.
        asyncio.IncompleteReadError: The stream ended before it.
    """

    line = await reader.readline()

    if not line.endswith(b'\n'):
        raise asyncio.IncompleteReadError(line, None)

    size = line.split(b';', 1)[0].strip(b' \t\r\n')

    if CHUNK_SIZE.fullmatch(size) is None:
        raise ValueError('malformed chunk size')

    return line, int(size, 16)


async def read_chunk_end(reader: asyncio.StreamReader) -> bytes:
    """
    Read the line break that ends a chunk.

    Raises:
        ValueError: The chunk is longer than its size says.
        asyncio.IncompleteReadError: The stream ended before it.
    """

    end = await reader.readexactly(2)

    if end != b'\r\n':
        raise ValueError('a chunk is longer than its size')

    return end


async def relay_chunked(reader: asyncio.StreamReader, writer: asyncio.StreamWriter, tap) -> None:
    """
    Relay a chunked body, including trailers, unchanged. A chunk is passed
    on in blocks, so one of any size never has to fit in memory.

    Args:
        reader: Source stream.
        writer: Destination writer.
        tap: Callback receiving the decoded chunk data.

    Raises:
        ValueError: A chunk is malformed; it is not passed on.
        asyncio.IncompleteReadError: The body is cut short.
    """

    while True:
        size_line, chunk_size = await read_chunk_size(reader)
        writer.write(size_line)

        if chunk_size == 0:
            writer.writelines(await read_trailers(reader))
            writer.write(b'\r\n')

            return

        await relay_length(reader, writer, chunk_size, tap)
        writer.write(await read_chunk_end(reader))


async def read_trailers(reader: asyncio.StreamReader) -> List[bytes]:
    """
    Read the trailer section that ends a chunked body.

    Args:
        reader: Source stream positioned after the last chunk.

    Returns:
        Raw trailer lines, without the final blank line.

    Raises:
        asyncio.IncompleteReadError: The stream ended before the blank line.
    """

    trailers: List[bytes] = []

    while True:
        line = await reader.readline()

        if not line.endswith(b'\n'):
            raise asyncio.IncompleteReadError(line, None)

        if line in (b'\r\n', b'\n'):
            return trailers

        trailers.append(line)


async def pipe(
    client_reader:   asyncio.StreamReader,
    client_writer:   asyncio.StreamWriter,
    upstream_reader: asyncio.StreamReader,
    upstream_writer: asyncio.StreamWriter,
    client_tap:      Optional[Tap] = None,
    upstream_tap:    Optional[Tap] = None,
) -> None:
    """
    Copy bytes in both directions after a protocol switch (101).

    A tap receives a copy of every chunk after it was handed to the other
    side's writer, so it never delays or changes the relay.

    Args:
        client_reader: Decrypted client stream.
        client_writer: Writer to the client.
        upstream_reader: Upstream stream.
        upstream_writer: Writer to the upstream.
        client_tap: Called with each chunk the client sent.
        upstream_tap: Called with each chunk the upstream sent.
    """

    async def copy(source: asyncio.StreamReader, destination: asyncio.StreamWriter, tap: Optional[Tap]) -> None:
        """
        Forward data until the source closes.
        """

        while True:
            data = await source.read(BUFFER_SIZE)

            if not data:
                return

            destination.write(data)

            if tap is not None:
                tap(data)

            await destination.drain()

    tasks = [
        asyncio.create_task(copy(client_reader, upstream_writer, client_tap)),
        asyncio.create_task(copy(upstream_reader, client_writer, upstream_tap)),
    ]

    await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)

    for task in tasks:
        task.cancel()

    await asyncio.gather(*tasks, return_exceptions=True)


def log_headers(direction: str, start_line: str, headers) -> None:
    """
    Log a start line and headers in verbose mode.

    Args:
        direction: '>>' for requests, '<<' for responses.
        start_line: Request or status line.
        headers: Header (name, value) pairs.
    """

    lines = [f'  {direction} {start_line}']
    lines.extend(f'  {direction} {name}: {value}' for name, value in headers)
    lines.append(f'  {direction}')

    logger.info('\n'.join(lines))
