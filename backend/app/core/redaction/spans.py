"""
Locate credentials in text.

`find_secrets` reports the spans the interface's `findSecrets` reports for
the same text: header values (keeping the auth scheme), cookie values
(keeping cookie names), both also where a header is quoted inside a line
(`app.core.redaction.inline`), sensitive query and form parameters, sensitive
JSON string fields and well-known token formats. Overlapping spans are
merged and keep the kind of the first one.
"""

import re

from dataclasses import dataclass
from typing import List
from urllib.parse import unquote

from app.core.redaction.inline import inline_spans
from app.core.redaction.patterns import (
    FORM_FIELD,
    FORMATS,
    JSON_FIELD,
    JSON_NUMBER,
    QUERY_PARAM,
    auth_scheme,
    is_sensitive_header,
    is_sensitive_name,
    split_header,
)


@dataclass
class SecretSpan:
    """
    A stretch of text that holds a credential.

    Attributes:
        start: Offset of the first character.
        end: Offset after the last character.
        kind: Label shown in the placeholder.
    """

    start: int
    end:   int
    kind:  str


def decode_name(value: str) -> str:
    """
    Decode a URL-encoded parameter name like `decodeURIComponent`.

    Args:
        value: Raw name, `+` meaning a space.

    Returns:
        The decoded name, or the raw name when it is not valid UTF-8.
    """

    try:
        return unquote(value.replace('+', ' '), errors='strict')

    except UnicodeDecodeError:
        return value


def push(spans: List[SecretSpan], start: int, end: int, kind: str) -> None:
    """
    Record a span unless it is empty.

    Args:
        spans: Collected spans.
        start: Span start.
        end: Span end.
        kind: Span kind.
    """

    if end > start:
        spans.append(SecretSpan(start, end, kind))


def header_spans(text: str, spans: List[SecretSpan]) -> None:
    """
    Collect credential header values, line by line.

    Args:
        text: Text to inspect.
        spans: Collected spans.
    """

    offset = 0

    for line in text.split('\n'):
        header = split_header(line)

        if header and is_sensitive_header(header[0]):
            name, value = header
            content = line[:-1] if line.endswith('\r') else line
            value_start = offset + len(content) - len(value)
            lower = name.lower()

            if lower in ('cookie', 'set-cookie'):
                pairs = value.split(';') if lower == 'cookie' else [value.split(';')[0]]
                cursor = value_start

                for pair in pairs:
                    at = text.find(pair, cursor)
                    eq = pair.find('=')

                    if at >= 0 and eq >= 0:
                        push(spans, at + eq + 1, at + len(pair), 'cookie')

                    cursor = at + len(pair) if at >= 0 else cursor

            else:
                scheme = auth_scheme(value)

                push(spans, value_start + len(scheme), value_start + len(value), scheme.strip() or 'header')

        offset += len(line) + 1


def parameter_spans(text: str, spans: List[SecretSpan]) -> None:
    """
    Collect sensitive query parameters, form fields and JSON string fields.

    Args:
        text: Text to inspect.
        spans: Collected spans.
    """

    for pattern in (QUERY_PARAM, FORM_FIELD):
        for match in pattern.finditer(text):
            if is_sensitive_name(decode_name(match.group(2))):
                start = match.start() + len(match.group(1)) + len(match.group(2)) + 1

                push(spans, start, start + len(match.group(3)), 'parameter')

    for match in JSON_FIELD.finditer(text):
        if is_sensitive_name(match.group(1)):
            start = match.start() + len(match.group(1)) + 2 + len(match.group(2)) + 1

            push(spans, start, start + len(match.group(3)), 'field')

    for match in JSON_NUMBER.finditer(text):
        if is_sensitive_name(match.group(1)):
            start = match.start() + len(match.group(1)) + 2 + len(match.group(2))

            push(spans, start, start + len(match.group(3)), 'field')


def multipart_spans(text: str, spans: List[SecretSpan]) -> None:
    """
    Collect the body of each `multipart/form-data` part whose field name
    is sensitive.

    A part's value sits on its own lines after the part headers, so the
    name=value and JSON scanners never see it: without this, a password
    or a client secret posted as form-data would go out in the clear. The
    boundary is read from the body's own first delimiter line, so no
    Content-Type header is needed. The span is the part body exactly,
    without the CRLF that introduces the next boundary.

    Args:
        text: Body text.
        spans: Collected spans.
    """

    newline = text.find('\n')

    if newline <= 0:
        return

    first = text[:newline].rstrip()

    if len(first) < 3 or not first.startswith('--'):
        return

    boundary = re.escape(first[2:])
    opening = re.compile(r'(?:^|\r?\n)--' + boundary + r'[ \t]*\r?\n')
    following = re.compile(r'\r?\n--' + boundary)
    blank = re.compile(r'\r?\n\r?\n')
    disposition = re.compile(r'content-disposition\b[^\r\n]*', re.IGNORECASE)
    field = re.compile(r';[ \t]*name[ \t]*=[ \t]*(?:"([^"\r\n]*)"|([^";\r\n]+))', re.IGNORECASE)

    for mark in opening.finditer(text):
        head = mark.end()
        split = blank.search(text, head)

        if split is None:
            continue

        stop = following.search(text, head)

        if stop is not None and stop.start() < split.start():
            continue

        name = disposition.search(text[head:split.start()])

        if name is None:
            continue

        parameter = field.search(name.group(0))

        if parameter is None:
            continue

        raw = parameter.group(1) if parameter.group(1) is not None else parameter.group(2)

        if not is_sensitive_name(decode_name(raw.strip())):
            continue

        body_start = split.end()
        terminator = following.search(text, body_start)
        body_end = terminator.start() if terminator is not None else len(text)

        push(spans, body_start, body_end, 'field')


def format_spans(text: str, spans: List[SecretSpan]) -> None:
    """
    Collect well-known token formats.

    Args:
        text: Text to inspect.
        spans: Collected spans.
    """

    for token in FORMATS:
        for match in token.pattern.finditer(text):
            push(spans, match.start(), match.end(), token.kind)


def merge_spans(spans: List[SecretSpan]) -> List[SecretSpan]:
    """
    Merge overlapping and touching spans.

    Args:
        spans: Spans in any order.

    Returns:
        Disjoint spans in text order; a merged span keeps the first kind.
    """

    merged: List[SecretSpan] = []

    for span in sorted(spans, key=lambda item: (item.start, -item.end)):
        last = merged[-1] if merged else None

        if last and span.start <= last.end:
            last.end = max(last.end, span.end)

        else:
            merged.append(SecretSpan(span.start, span.end, span.kind))

    return merged


def find_secrets(text: str) -> List[SecretSpan]:
    """
    Find every credential span in a block of text.

    Args:
        text: Text to inspect.

    Returns:
        Disjoint spans in text order.
    """

    spans: List[SecretSpan] = []

    header_spans(text, spans)

    for start, end, kind in inline_spans(text):
        push(spans, start, end, kind)

    parameter_spans(text, spans)
    multipart_spans(text, spans)
    format_spans(text, spans)

    return merge_spans(spans)
