"""
HAR body text in both directions.

A body is written as text when its media type is textual (or unknown)
and its bytes are valid UTF-8; anything else is written as base64 with
`encoding: "base64"`, so no byte is ever lost or reinterpreted. Reading
reverses exactly that.
"""

import base64
import binascii
import re

from dataclasses import dataclass
from typing import Any, Dict, Optional

from app.core.proxy.content import is_textual


WHITESPACE = re.compile(rb'\s+')


class EntryError(ValueError):
    """
    Raised when one HAR entry cannot be imported; the message is the
    reason reported for the skipped entry.
    """


@dataclass(frozen=True)
class HarBody:
    """
    One body prepared for a HAR entry.

    Attributes:
        data: Bytes to write (decoded and redacted as the export chose).
        mime: Media type for `mimeType`.
        size: Size of the body on the wire, as captured.
        truncated: Storage kept only the start of the body.
        decoded: Content codings were removed from `data`.
        decoded_truncated: Decoding stopped at its output limit.
        clipped: The export kept only the start of `data`.
        omitted: The content coding could not be removed for redaction.
    """

    data:              bytes
    mime:              str
    size:              int
    truncated:         bool = False
    decoded:           bool = False
    decoded_truncated: bool = False
    clipped:           bool = False
    omitted:           bool = False

    @property
    def incomplete(self) -> bool:
        """
        Whether the written bytes are not the whole body.
        """

        return self.truncated or self.decoded_truncated or self.clipped or self.omitted


def text_fields(data: bytes, mime: Optional[str]) -> Dict[str, Any]:
    """
    Body bytes as HAR `text`, with `encoding` when base64.

    Args:
        data: Body bytes.
        mime: Media type, if known.

    Returns:
        {text} or {text, encoding: 'base64'}.
    """

    if mime is None or mime == 'x-unknown' or is_textual(mime):
        try:
            return {'text': data.decode('utf-8')}

        except UnicodeDecodeError:
            pass

    return {'text': base64.b64encode(data).decode('ascii'), 'encoding': 'base64'}


def read_text(text: Any, encoding: Any, side: str) -> bytes:
    """
    Bytes of a HAR `text` field.

    Args:
        text: The `text` value (a string, or missing).
        encoding: The `encoding` value; only `base64` is defined.
        side: 'request' or 'response', for the reason of a failure.

    Returns:
        Body bytes; empty when there is no text.

    Raises:
        EntryError: The text is not a string, the encoding is unknown, or
            the base64 is invalid.
    """

    if text is None:
        return b''

    if not isinstance(text, str):
        raise EntryError(f'{side} body text is not a string')

    if encoding in (None, ''):
        return text.encode('utf-8', errors='surrogatepass')

    if encoding != 'base64':
        raise EntryError(f'{side} body encoding is not supported')

    try:
        return base64.b64decode(WHITESPACE.sub(b'', text.encode('ascii')), validate=True)

    except (UnicodeEncodeError, binascii.Error, ValueError) as error:
        raise EntryError(f'{side} body is not valid base64') from error
