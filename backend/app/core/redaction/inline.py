"""
Locate credential headers quoted in the middle of a line.

A raw message starts every header on its own line; people and models
quote one inside a sentence, a list item or a command. Where such a value
ends, and whether it is a value at all, is less certain there, so a
credential is masked only when it looks like one: `Bearer authentication`
is prose, `Bearer 9f8e7d6c5b4a` is not.

Mirrors `frontend/src/utils/inlineSecrets.ts` rule for rule. Each stretch
of text is read once, so the time stays linear on hostile input.
"""

import re

from typing import List, Optional, Tuple

from app.core.redaction.patterns import JS_SPACE


SPACE = r'[ \t\u00a0]'

STOP = JS_SPACE + '"\'`<>•'

PARAMETER = rf'[A-Za-z][A-Za-z0-9_-]{{0,63}}=(?:"[^"\n]*"|[^{STOP},]+)'

INLINE_HEADER = re.compile(rf'(?<![A-Za-z0-9_-])([A-Za-z][A-Za-z0-9_-]{{2,63}})[*`]{{0,3}}:[*`]{{0,3}}({SPACE}*)["\'`]?')

INLINE_NAME = re.compile(
    r'^x-.*(?:token|secret|session|password|passwd|api[-_]?key|auth|credential|signature)'
    r'|^(?:proxy-)?auth(?:orization)?$'
    r'|(?:password|passwd|secret|token|api[-_]?key|credentials?|signature|session(?:[-_]?(?:id|key))?)$',
)
"""
Matched against the lower-case name. Narrower than the names of whole
header lines: `auth-bypass: CVE-2026-1` and `Author: Jane` are ordinary
text.
"""

KNOWN_SCHEME = re.compile(rf'(Bearer|Basic|Digest|Token|Negotiate|NTLM|AWS4-HMAC-SHA256){SPACE}+["\'`]?', re.IGNORECASE | re.ASCII)

OTHER_SCHEME = re.compile(rf'[A-Za-z-]{{1,32}}{SPACE}+["\'`]?')

PARAMETERS = re.compile(rf'{PARAMETER}(?:,{SPACE}*{PARAMETER})*')

WORD = re.compile(rf'[^{STOP}]+')

COOKIE_PAIR = re.compile(rf'([!#$%&\'*+\-.^_`|~0-9A-Za-z]{{1,128}}=)("[^"\n]*"|[^{STOP};]*)(;{SPACE}*)?')

PORT = re.compile(r'[0-9]{1,5}(?![A-Za-z0-9_~+=-])')

BARE_SCHEME = re.compile(
    rf'(?<![A-Za-z0-9_-])(Bearer|Basic){SPACE}+([A-Za-z0-9._~+/-]{{12,}}=*)(?![A-Za-z0-9._~+/=-]|"[A-Za-z0-9])',
    re.IGNORECASE | re.ASCII,
)

OPAQUE = re.compile(r'[0-9=]|[A-Za-z0-9]{20}')

MIXED_CASE = re.compile(r'[a-z][A-Z]')

CLOSING = '.,;:)]}*'

SHORTEST = 4

InlineSpan = Tuple[int, int, str]


def looks_secret(value: str, after_scheme: bool = False) -> bool:
    """
    Whether a word reads as a credential and not as prose or source code.

    Args:
        value: The word.
        after_scheme: Whether an authentication scheme came before it,
            which makes mixed case enough.

    Returns:
        True for a word with a digit, an equals sign or a long unbroken
        run of letters.
    """

    if len(value) < SHORTEST:
        return False

    return OPAQUE.search(value) is not None or (after_scheme and MIXED_CASE.search(value) is not None)


def cookie_spans(text: str, start: int, single: bool, spans: List[InlineSpan]) -> int:
    """
    Collect the values of the cookies listed from a position on.

    Args:
        text: Text to inspect.
        start: Where the first cookie starts.
        single: Whether only the first pair is a cookie (`Set-Cookie`).
        spans: Collected spans.

    Returns:
        Offset up to which the text was read.
    """

    end = start

    while (pair := COOKIE_PAIR.match(text, end)) is not None:
        value = pair.group(2).rstrip(CLOSING)
        value_start = pair.end(1)
        end = pair.end()

        if value:
            spans.append((value_start, value_start + len(value), 'cookie'))

        if single or pair.group(3) is None:
            break

    return end


def value_span(text: str, start: int, authorization: bool) -> Tuple[int, Optional[InlineSpan]]:
    """
    Find the credential in a header value.

    Args:
        text: Text to inspect.
        start: Where the value starts.
        authorization: Whether the header may name a scheme of any kind.

    Returns:
        Offset up to which the text was read, and the credential if any.
    """

    known = KNOWN_SCHEME.match(text, start)
    scheme = known or (OTHER_SCHEME.match(text, start) if authorization else None)

    if scheme is not None:
        at = scheme.end()
        found = PARAMETERS.match(text, at) or WORD.match(text, at)
        value = found.group(0).rstrip(CLOSING) if found else ''
        end = found.end() if found else at

        if looks_secret(value, after_scheme=True):
            return end, (at, at + len(value), known.group(1) if known else 'header')

        if known:
            return end, None

    found = WORD.match(text, start)
    value = found.group(0).rstrip(CLOSING) if found else ''
    end = found.end() if found else start

    return end, (start, start + len(value), 'header') if looks_secret(value) else None


def inline_spans(text: str) -> List[InlineSpan]:
    """
    Find the credentials of headers quoted anywhere in a text, and those
    that follow a bare `Bearer` or `Basic`.

    Args:
        text: Text to inspect.

    Returns:
        (start, end, kind) of each credential.
    """

    spans: List[InlineSpan] = []
    done = 0

    for header in INLINE_HEADER.finditer(text):
        name = header.group(1).lower()
        start = header.end()

        if start < done:
            continue

        if name in ('cookie', 'set-cookie'):
            done = cookie_spans(text, start, name == 'set-cookie', spans)

            continue

        if INLINE_NAME.search(name) is None or (not header.group(2) and PORT.match(text, start)):
            continue

        done, span = value_span(text, start, name.endswith('authorization'))

        if span is not None:
            spans.append(span)

    for bare in BARE_SCHEME.finditer(text):
        value = bare.group(2).rstrip(CLOSING)

        if looks_secret(value, after_scheme=True):
            spans.append((bare.start(2), bare.start(2) + len(value), bare.group(1)))

    return spans
