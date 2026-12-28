"""
Message body content helpers.

Undoes HTTP content codings (gzip, deflate, br, zstd, stacked) and classifies
bodies by media type for display. Captured bytes are never modified: these
helpers only produce a presentation copy.

Every decoder is incremental and bounded by an output cap, so a
decompression bomb can never allocate more than the cap (plus one internal
block). Brotli and Zstandard support is optional: when the backing package
is missing the body is simply left undecoded.
"""

import zlib

from dataclasses import dataclass
from typing import Callable, Dict, Iterable, List, Optional, Tuple

from app.core.proxy.constants import BUFFER_SIZE, DECODE_LIMIT, SNIFF_WINDOW, ZSTD_WINDOW_LOG


try:
    import brotli

except ImportError:
    brotli = None

try:
    from compression import zstd as stdlib_zstd

except ImportError:
    stdlib_zstd = None

try:
    import zstandard

except ImportError:
    zstandard = None


TEXTUAL_TYPES = frozenset({
    'application/json',
    'application/javascript',
    'application/ecmascript',
    'application/xml',
    'application/x-www-form-urlencoded',
    'application/graphql',
    'application/x-ndjson',
    'application/yaml',
    'application/x-yaml',
    'application/toml',
    'application/csp-report',
})

MAGIC_NUMBERS: List[Tuple[bytes, str]] = [
    (b'\x89PNG\r\n\x1a\n', 'image/png'),
    (b'\xff\xd8\xff',      'image/jpeg'),
    (b'GIF87a',            'image/gif'),
    (b'GIF89a',            'image/gif'),
    (b'%PDF-',             'application/pdf'),
    (b'PK\x03\x04',        'application/zip'),
    (b'PK\x05\x06',        'application/zip'),
    (b'\x1f\x8b',          'application/gzip'),
    (b'\x00asm',           'application/wasm'),
]

Decoded = Tuple[bytes, bool]


class UndecodableError(Exception):
    """
    Raised when a body cannot be decoded at all.
    """


@dataclass
class DecodeResult:
    """
    Outcome of removing a body's content codings.

    Attributes:
        data: Decoded bytes, or the original bytes when decoding failed.
        decoded: True when at least one coding was removed.
        truncated: True when the decoded output is incomplete, because the
            output cap was reached or the stored input ended early.
    """

    data:      bytes
    decoded:   bool
    truncated: bool


def _inflate(data: bytes, wbits: int, limit: int) -> Decoded:
    """
    Inflate zlib, raw deflate or (multi-member) gzip data within a cap.

    Args:
        data: Compressed bytes.
        wbits: zlib window bits selecting the container format.
        limit: Maximum number of output bytes.

    Returns:
        Output bytes and whether the stream was decoded completely.

    Raises:
        UndecodableError: If not a single byte could be decoded.
    """

    output = bytearray()
    pending = data

    while True:
        engine = zlib.decompressobj(wbits)

        try:
            while True:
                output += engine.decompress(pending, limit - len(output) + 1)

                if len(output) > limit:
                    return bytes(output[:limit]), False

                pending = engine.unconsumed_tail

                if engine.eof or not pending:
                    break

        except zlib.error as error:
            if not output:
                raise UndecodableError(str(error)) from error

            return bytes(output), False

        if not engine.eof:
            return bytes(output), False

        pending = engine.unused_data

        if not (wbits > zlib.MAX_WBITS and pending.startswith(b'\x1f\x8b')):
            return bytes(output), True


def _gunzip(data: bytes, limit: int) -> Decoded:
    """
    Decode the gzip coding.

    Args:
        data: Compressed bytes.
        limit: Output cap.

    Returns:
        Output bytes and completeness.
    """

    return _inflate(data, 16 + zlib.MAX_WBITS, limit)


def _deflate(data: bytes, limit: int) -> Decoded:
    """
    Decode the deflate coding, accepting the raw deflate some servers send.

    Args:
        data: Compressed bytes.
        limit: Output cap.

    Returns:
        Output bytes and completeness.
    """

    try:
        return _inflate(data, zlib.MAX_WBITS, limit)

    except UndecodableError:
        return _inflate(data, -zlib.MAX_WBITS, limit)


def _unbrotli(data: bytes, limit: int) -> Decoded:
    """
    Decode the br coding with the bounded `output_buffer_limit` API.

    Brotli releases before 1.2 have no output limit; with those the body is
    left undecoded rather than decompressed without a bound.

    Args:
        data: Compressed bytes.
        limit: Output cap.

    Returns:
        Output bytes and completeness.

    Raises:
        UndecodableError: If brotli is unavailable or the data is invalid.
    """

    if brotli is None or not hasattr(brotli.Decompressor, 'can_accept_more_data'):
        raise UndecodableError('brotli >= 1.2 is not installed')

    engine = brotli.Decompressor()
    output = bytearray()

    try:
        output += engine.process(data, output_buffer_limit=limit - len(output) + 1)

        while not engine.is_finished() and len(output) <= limit and not engine.can_accept_more_data():
            chunk = engine.process(b'', output_buffer_limit=limit - len(output) + 1)

            if not chunk:
                break

            output += chunk

    except brotli.error as error:
        if not output:
            raise UndecodableError(str(error)) from error

        return bytes(output[:limit]), False

    if len(output) > limit:
        return bytes(output[:limit]), False

    return bytes(output), engine.is_finished()


def _unzstd_stdlib(data: bytes, limit: int) -> Decoded:
    """
    Decode the zstd coding with `compression.zstd` (Python 3.14+).

    Args:
        data: Compressed bytes.
        limit: Output cap.

    Returns:
        Output bytes and completeness.

    Raises:
        UndecodableError: If the data is invalid.
    """

    options = {stdlib_zstd.DecompressionParameter.window_log_max: ZSTD_WINDOW_LOG}
    output = bytearray()
    pending = data

    try:
        while True:
            engine = stdlib_zstd.ZstdDecompressor(options=options)

            while True:
                output += engine.decompress(pending, limit - len(output) + 1)
                pending = b''

                if len(output) > limit:
                    return bytes(output[:limit]), False

                if engine.eof or engine.needs_input:
                    break

            if not engine.eof:
                return bytes(output), False

            pending = engine.unused_data

            if not pending:
                return bytes(output), True

    except stdlib_zstd.ZstdError as error:
        if not output:
            raise UndecodableError(str(error)) from error

        return bytes(output), False


def _unzstd_package(data: bytes, limit: int) -> Decoded:
    """
    Decode the zstd coding with the `zstandard` package.

    Args:
        data: Compressed bytes.
        limit: Output cap.

    Returns:
        Output bytes and completeness.

    Raises:
        UndecodableError: If the data is invalid.
    """

    engine = zstandard.ZstdDecompressor(max_window_size=1 << ZSTD_WINDOW_LOG)
    output = bytearray()

    try:
        with engine.stream_reader(data, read_across_frames=True) as reader:
            while len(output) <= limit:
                chunk = reader.read(min(BUFFER_SIZE, limit - len(output) + 1))

                if not chunk:
                    return bytes(output), True

                output += chunk

    except zstandard.ZstdError as error:
        if not output:
            raise UndecodableError(str(error)) from error

        return bytes(output), False

    return bytes(output[:limit]), False


def _unzstd(data: bytes, limit: int) -> Decoded:
    """
    Decode the zstd coding, preferring the standard library.

    The window is limited to 8 MiB, the limit RFC 9659 sets for HTTP, so a
    frame cannot make the decoder reserve a huge window either.

    Args:
        data: Compressed bytes.
        limit: Output cap.

    Returns:
        Output bytes and completeness.

    Raises:
        UndecodableError: If no zstd implementation is available.
    """

    if stdlib_zstd is not None:
        return _unzstd_stdlib(data, limit)

    if zstandard is not None:
        return _unzstd_package(data, limit)

    raise UndecodableError('zstd support is not installed')


DECODERS: Dict[str, Callable[[bytes, int], Decoded]] = {
    'gzip':    _gunzip,
    'x-gzip':  _gunzip,
    'deflate': _deflate,
    'br':      _unbrotli,
    'zstd':    _unzstd,
}


def content_encoding(headers: Iterable[Tuple[str, str]]) -> Optional[str]:
    """
    Join all Content-Encoding values in wire order.
    """

    return ', '.join(value for name, value in headers if name.lower() == 'content-encoding') or None


def content_codings(encoding: Optional[str]) -> List[str]:
    """
    Split a Content-Encoding value into codings, ignoring identity.

    Args:
        encoding: Header value such as 'gzip, br'.

    Returns:
        Lower-case codings in the order they were applied.
    """

    if not encoding:
        return []

    tokens = (token.strip().lower() for token in encoding.split(','))

    return [token for token in tokens if token and token != 'identity']


def decode_content(data: bytes, encoding: Optional[str], limit: int = DECODE_LIMIT) -> DecodeResult:
    """
    Remove content codings for display, in reverse order of application.

    Args:
        data: Body bytes as stored.
        encoding: Content-Encoding header value.
        limit: Output cap applied to every decoding stage.

    Returns:
        DecodeResult; the input unchanged when any coding is unknown or
        cannot be decoded.
    """

    codings = content_codings(encoding)

    if not codings or any(coding not in DECODERS for coding in codings):
        return DecodeResult(data=data, decoded=False, truncated=False)

    output = data
    complete = True

    try:
        for coding in reversed(codings):
            output, finished = DECODERS[coding](output, limit)
            complete = complete and finished

    except UndecodableError:
        return DecodeResult(data=data, decoded=False, truncated=False)

    return DecodeResult(data=output, decoded=True, truncated=not complete)


def media_type(content_type: Optional[str]) -> Optional[str]:
    """
    Media type of a Content-Type value without parameters.

    Args:
        content_type: Header value.

    Returns:
        Lower-case media type or None.
    """

    if not content_type:
        return None

    return content_type.split(';', 1)[0].strip().lower() or None


def sniff_mime(data: bytes) -> Optional[str]:
    """
    Guess a media type from leading bytes.

    Args:
        data: Body bytes (decoded).

    Returns:
        Media type, or None when nothing matched.
    """

    for magic, mime in MAGIC_NUMBERS:
        if data.startswith(magic):
            return mime

    if data[:4] == b'RIFF' and data[8:12] == b'WEBP':
        return 'image/webp'

    head = data[:SNIFF_WINDOW].lstrip(b'\xef\xbb\xbf \t\r\n').lower()

    if head.startswith(b'<svg') or (head.startswith(b'<?xml') and b'<svg' in head):
        return 'image/svg+xml'

    if head.startswith(b'<?xml'):
        return 'application/xml'

    if head.startswith((b'<!doctype html', b'<html')):
        return 'text/html'

    if head.startswith((b'{', b'[')):
        return 'application/json'

    return None


def is_textual(mime: Optional[str]) -> bool:
    """
    Whether a media type carries text.

    Args:
        mime: Media type.

    Returns:
        True for text/*, known textual application types and +json/+xml.
    """

    if not mime:
        return False

    return (
        mime.startswith('text/')
        or mime in TEXTUAL_TYPES
        or mime.endswith(('+json', '+xml'))
        or 'javascript' in mime
    )
