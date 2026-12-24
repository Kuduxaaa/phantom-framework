"""
Provider failures as stable codes (`docs/agents/model-providers.md`):
`auth` (401/403), `rate_limit` (429, `Retry-After` kept),
`context_exceeded` (413 or a context message), `invalid_model` (404, or
400 naming the model), `unavailable` (5xx, redirects, connection
failures), `interrupted` (a stream cut short), `bad_request`. Network
failures, gateway errors and short rate limits are marked transient (a
retry may fix them).
"""

import json

from typing import Callable, Mapping, Optional

import httpx

from app.agents.providers.types import ErrorEvent


MESSAGE_LIMIT = 300

PASSING = (500, 502, 503, 504, 529)

SHORT_WAIT = 20.0

CONTEXT_WORDS = ('context length', 'context_length', 'maximum context', 'too many tokens', 'prompt is too long', 'token limit', 'context window')


def http_failure(status: int, body: str, headers: Mapping[str, str], clean: Callable[[str], str]) -> ErrorEvent:
    """
    The error of an HTTP failure.

    Args:
        status: HTTP status.
        body: Response body.
        headers: Response headers.
        clean: Makes a provider message safe to show.
    """

    message = clean(error_message(body) or f'HTTP {status}')
    lowered = message.lower()
    retry_after = retry_seconds(headers.get('retry-after'))

    if 300 <= status < 400:
        return ErrorEvent('unavailable', f'The provider answered with a redirect ({status}); redirects are not followed')

    if status in (401, 403):
        return ErrorEvent('auth', message)

    if status == 429:
        return ErrorEvent('rate_limit', message, retry_after=retry_after, transient=retry_after is not None and retry_after <= SHORT_WAIT)

    if status == 413 or any(word in lowered for word in CONTEXT_WORDS):
        return ErrorEvent('context_exceeded', message)

    if status == 404 or (status == 400 and 'model' in lowered):
        return ErrorEvent('invalid_model', message)

    if status >= 500:
        return ErrorEvent('unavailable', message, retry_after=retry_after, transient=status in PASSING and (retry_after or 0) <= SHORT_WAIT)

    return ErrorEvent('bad_request', message)


def network_failure(error: httpx.HTTPError) -> ErrorEvent:
    """
    The error of a network failure; connection failures are transient.
    """

    if isinstance(error, (httpx.ConnectError, httpx.ConnectTimeout)):
        return ErrorEvent('unavailable', 'Could not connect to the provider', transient=True)

    if isinstance(error, httpx.TimeoutException):
        return ErrorEvent('unavailable', 'The provider did not answer in time', transient=True)

    if isinstance(error, (httpx.RemoteProtocolError, httpx.ReadError)):
        return ErrorEvent('interrupted', 'The provider closed the stream', transient=True)

    return ErrorEvent('unavailable', f'Network error ({type(error).__name__})', transient=True)


def error_message(body: str) -> str:
    """
    The message of a provider error body (`{"error": {"message"}}` and
    variants), or the start of the body.
    """

    try:
        data = json.loads(body)

    except ValueError:
        return body.strip()[:MESSAGE_LIMIT]

    if isinstance(data, list) and data:
        data = data[0]

    if isinstance(data, dict):
        error = data.get('error', data)

        if isinstance(error, dict):
            return str(error.get('message') or error.get('type') or '')

        return str(error)

    return ''


def retry_seconds(value: Optional[str]) -> Optional[float]:
    """
    A `Retry-After` header in seconds (delta form only).
    """

    try:
        return max(0.0, float(value)) if value else None

    except ValueError:
        return None
