"""
Redact message bodies by media type.

JSON bodies are redacted field by field (`app.core.redaction.walker`):
values under sensitive keys are masked whatever their type, reflected
header lists are masked like headers, and other strings are scanned like
text. The result is JSON again (re-serialised, compact or indented like
the original). Form and
text bodies are scanned as text. Bytes that are not UTF-8 are scanned one
byte per character and only the matched stretches are replaced.
"""

import json

from typing import Any, Optional

from app.core.redaction.spans import find_secrets
from app.core.redaction.text import placeholder, redact_text
from app.core.redaction.walker import redact_data


def is_json(text: str, mime: Optional[str]) -> bool:
    """
    Whether a body should be treated as JSON.

    Args:
        text: Body text.
        mime: Media type, if known.

    Returns:
        True for JSON media types, or JSON-looking text without a type.
    """

    if mime:
        return 'json' in mime.lower()

    return text.removeprefix('\ufeff').lstrip()[:1] in ('{', '[')


def redact_json(text: str, *, invalid: Optional[str] = None) -> str:
    """
    Redact a JSON document field by field.

    Args:
        text: JSON text.
        invalid: Replacement for invalid JSON. Defaults to text redaction.

    Returns:
        Redacted JSON text, the original text when no values were masked
        or discarded, or the invalid-JSON fallback.
    """

    source = text.removeprefix('\ufeff')
    duplicate_keys = False

    def collect_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        nonlocal duplicate_keys
        fields = dict(pairs)
        duplicate_keys = duplicate_keys or len(fields) != len(pairs)
        return fields

    try:
        document = json.loads(source, object_pairs_hook=collect_object)
    except ValueError:
        return invalid if invalid is not None else redact_text(text)

    redacted = redact_data(document)
    # The parser discards earlier values for repeated keys. Returning the
    # original text could restore values that the redactor never saw.
    if not duplicate_keys and redacted == document:
        return text

    prefix = '\ufeff' if text.startswith('\ufeff') else ''
    if '\n' in source.strip():
        rendered = json.dumps(redacted, ensure_ascii=False, indent=2)
    else:
        rendered = json.dumps(redacted, ensure_ascii=False, separators=(',', ':'))

    # Keep lone surrogates escaped so the result remains UTF-8.
    return prefix + rendered.encode('utf-8', errors='backslashreplace').decode('utf-8')


def redact_body(text: str, mime: Optional[str] = None) -> str:
    """
    Redact a body given as text.

    Args:
        text: Body text.
        mime: Media type from Content-Type, if known.

    Returns:
        The redacted body text.
    """

    if is_json(text, mime):
        return redact_json(text)

    return redact_text(text)


def redact_binary(data: bytes) -> bytes:
    """
    Redact credentials inside bytes that are not UTF-8 text.

    Each byte is read as one character, so detected stretches are replaced
    in place and the surrounding bytes stay exactly as they were.

    Args:
        data: Body bytes.

    Returns:
        Bytes with credentials replaced by UTF-8 placeholders.
    """

    text = data.decode('latin-1')
    spans = find_secrets(text)

    if not spans:
        return data

    parts = []
    last = 0

    for span in spans:
        parts.append(data[last:span.start])
        parts.append(placeholder(text[span.start:span.end], span.kind).encode('utf-8'))

        last = span.end

    parts.append(data[last:])

    return b''.join(parts)


def redact_bytes(data: bytes, mime: Optional[str] = None) -> bytes:
    """
    Redact a body given as bytes.

    Args:
        data: Body bytes without content codings.
        mime: Media type, if known.

    Returns:
        Redacted bytes; UTF-8 bodies stay UTF-8.
    """

    try:
        text = data.decode('utf-8')

    except UnicodeDecodeError:
        return redact_binary(data)

    return redact_body(text, mime).encode('utf-8')
