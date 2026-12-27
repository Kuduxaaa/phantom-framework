"""
Detection rules shared with the interface.

These patterns mirror `frontend/src/utils/secrets.ts` rule for rule, so
the server and the interface mask the same spans of the same text. The
shared vectors in `tests/fixtures/redaction_cases.json` (copied to
`frontend/src/utils/__tests__/`) keep both sides in agreement.

JavaScript and Python regular expressions differ in a few classes, so the
JavaScript meaning is spelled out where it matters: `\\s` is the
ECMAScript white-space set, `.` excludes every ECMAScript line terminator
and `\\b` is ASCII-only.
"""

import re

from dataclasses import dataclass
from typing import Optional, Tuple


JS_SPACE = '\t\n\v\f\r    -     　﻿'

JS_DOT = '[^\n\r  ]'

SENSITIVE_HEADER = re.compile(
    r'^(authorization|proxy-authorization|cookie|set-cookie)$'
    r'|(token|secret|session|password|passwd|api[-_]?key|auth|credential|signature)',
    re.IGNORECASE,
)

SENSITIVE_NAME = re.compile(
    r'(password|passwd|pwd|pass|secret|client_secret|token|access_token|refresh_token|id_token|auth|'
    r'auth_token|authorization|api_key|apikey|api-key|x-api-key|key|private_key|session|session_id|'
    r'sessionid|sid|jwt|bearer|code|otp|signature|sig|credential|credentials|csrf|csrf_token|xsrf_token)',
    re.IGNORECASE,
)

SCHEME = re.compile(rf'(Bearer|Basic|Digest|Token|Negotiate|NTLM|AWS4-HMAC-SHA256)[{JS_SPACE}]+', re.IGNORECASE)

HEADER_LINE = re.compile(rf"([!#$%&'*+\-.^_`|~0-9A-Za-z]+):[{JS_SPACE}]?({JS_DOT}*)")

QUERY_PARAM = re.compile(rf'([?&;])([^=&#{JS_SPACE}]+)=([^&#{JS_SPACE}]*)')

JSON_FIELD = re.compile(rf'"([^"\\]{{1,64}})"([{JS_SPACE}]*:[{JS_SPACE}]*)"((?:\\{JS_DOT}|[^"\\])*)"')

FORM_FIELD = re.compile(rf'(^|[&{JS_SPACE}])([A-Za-z0-9_.\-\[\]]{{1,64}})=((?:[^&{JS_SPACE}]*[^&;{JS_SPACE}])?)')


@dataclass(frozen=True)
class TokenFormat:
    """
    A well-known credential format recognised anywhere in text.

    Attributes:
        kind: Label shown in the placeholder.
        pattern: Compiled pattern of the whole token.
    """

    kind:    str
    pattern: re.Pattern


FORMATS: Tuple[TokenFormat, ...] = (
    TokenFormat('private key',  re.compile(r'-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----', re.ASCII)),
    TokenFormat('JWT',          re.compile(r'\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}', re.ASCII)),
    TokenFormat('AWS key',      re.compile(r'\b(?:AKIA|ASIA)[A-Z0-9]{16}\b', re.ASCII)),
    TokenFormat('GitHub token', re.compile(r'\bgh[pousr]_[A-Za-z0-9]{30,}\b', re.ASCII)),
    TokenFormat('GitHub token', re.compile(r'\bgithub_pat_[A-Za-z0-9_]{20,}\b', re.ASCII)),
    TokenFormat('GitLab token', re.compile(r'\bglpat-[A-Za-z0-9_-]{20,}\b', re.ASCII)),
    TokenFormat('Slack token',  re.compile(r'\bxox[abposr]-[A-Za-z0-9-]{10,}\b', re.ASCII)),
    TokenFormat('Stripe key',   re.compile(r'\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}\b', re.ASCII)),
    TokenFormat('Google key',   re.compile(r'\bAIza[0-9A-Za-z_-]{35}\b', re.ASCII)),
    TokenFormat('OpenAI key',   re.compile(r'\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}\b', re.ASCII)),
)


POLICY_HEADERS = 'access-control-'


def js_trim(value: str) -> str:
    """
    Trim white space the way `String.prototype.trim` does.

    Args:
        value: Text to trim.

    Returns:
        The text without leading and trailing ECMAScript white space.
    """

    return re.sub(rf'^[{JS_SPACE}]+|[{JS_SPACE}]+$', '', value)


def is_sensitive_header(name: str) -> bool:
    """
    Whether a header name carries credentials. The cross-origin policy
    headers do not: `Access-Control-Allow-Credentials` says true or false.

    Args:
        name: Header name.

    Returns:
        True for credential headers and names that mention a secret.
    """

    name = js_trim(name)

    return not name.lower().startswith(POLICY_HEADERS) and SENSITIVE_HEADER.search(name) is not None


def is_sensitive_name(name: str) -> bool:
    """
    Whether a parameter or JSON field name carries credentials.

    Args:
        name: Parameter or field name.

    Returns:
        True for names such as password, token or client_secret.
    """

    return SENSITIVE_NAME.fullmatch(js_trim(name)) is not None


def auth_scheme(value: str) -> str:
    """
    The authentication scheme prefix of a header value, with its spacing.

    Args:
        value: Header value.

    Returns:
        For example `Bearer ` or an empty string when there is no scheme.
    """

    match = SCHEME.match(value)

    return match.group(0) if match else ''


def split_header(line: str) -> Optional[Tuple[str, str]]:
    """
    Split a raw header line into name and value.

    A trailing carriage return (CRLF line endings) is ignored, so raw HTTP
    messages are recognised the same way as LF text.

    Args:
        line: One line of text.

    Returns:
        (name, value), or None when the line is not a header.
    """

    match = HEADER_LINE.fullmatch(line[:-1] if line.endswith('\r') else line)

    return (match.group(1), match.group(2)) if match else None


CREDENTIAL_HEADERS = frozenset({'authorization', 'proxy-authorization', 'cookie', 'set-cookie'})


def is_sensitive_key(name: str) -> bool:
    """
    Whether a key of structured data (JSON, evidence) holds a credential.

    Server-side structured redaction also treats keys named like the
    credential headers as sensitive, since reflected or logged requests
    often store headers by name.

    Args:
        name: Key.

    Returns:
        True for sensitive parameter names and credential header names.
    """

    return is_sensitive_name(name) or js_trim(name).lower() in CREDENTIAL_HEADERS
