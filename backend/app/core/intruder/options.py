"""
Run options of an attack.

| Option | Range | Default |
|---|---|---|
| `concurrency` | 1-20 requests in flight | 4 |
| `rate` | 0.5-50 requests per second | 10 |
| `jitter_ms` | 0-10,000 ms of random extra delay per request | 0 |
| `timeout` | 1-120 s per attempt | 30 |
| `retries` | 0-5 extra attempts after a network error | 1 |
| `follow_redirects` | follow up to 5 redirects, each checked against the scope | off |
| `update_content_length` | replace Content-Length with the real body length | on |
| `auth_failures` | 0-1,000 consecutive 401 / 407 / 419 / 440 answers that pause the attack (0: never) | 20 |
| `session_profile_id` | a session account of the workspace every request signs in as | none |
| `baseline` | send the template with its base values first, as the "Original" row to compare against | on |
"""

from dataclasses import asdict, dataclass
from typing import Any, Dict, Mapping, Optional

from app.core.intruder.limits import (
    DEFAULT_CONCURRENCY,
    DEFAULT_RATE,
    DEFAULT_RETRIES,
    DEFAULT_TIMEOUT,
    MAX_CONCURRENCY,
    MAX_JITTER_MS,
    MAX_RATE,
    MAX_RETRIES,
    MAX_TIMEOUT,
    MIN_CONCURRENCY,
    MIN_RATE,
    MIN_TIMEOUT,
)


class OptionsError(ValueError):
    """
    Raised when an option is out of range.

    Attributes:
        field: Offending option.
        message: Human readable explanation.
    """

    def __init__(self, field: str, message: str):
        super().__init__(f'{field}: {message}')

        self.field = field
        self.message = message


@dataclass(frozen=True)
class RunOptions:
    """
    Validated run options.
    """

    concurrency:           int = DEFAULT_CONCURRENCY
    rate:                  float = DEFAULT_RATE
    jitter_ms:             int = 0
    timeout:               int = DEFAULT_TIMEOUT
    retries:               int = DEFAULT_RETRIES
    follow_redirects:      bool = False
    update_content_length: bool = True
    auth_failures:         int = 20
    session_profile_id:    Optional[int] = None
    baseline:              bool = True

    def to_dict(self) -> Dict[str, Any]:
        """
        Stored form.
        """

        return asdict(self)


def bounded(value: Any, field: str, low: float, high: float, kind: type) -> Any:
    """
    Check a numeric option.

    Raises:
        OptionsError: Wrong type or out of range.
    """

    if isinstance(value, bool) or not isinstance(value, (int, float)) or (kind is int and not isinstance(value, int)):
        raise OptionsError(field, f'must be a number from {low:g} to {high:g}')

    if not low <= value <= high:
        raise OptionsError(field, f'must be from {low:g} to {high:g}')

    return kind(value)


def build_options(spec: Mapping[str, Any]) -> RunOptions:
    """
    Validate stored options; missing ones take their default.

    Raises:
        OptionsError: An option is unknown or out of range.
    """

    defaults = RunOptions()
    unknown = set(spec) - set(defaults.to_dict())

    if unknown:
        raise OptionsError(sorted(unknown)[0], 'is not an option')

    return RunOptions(
        concurrency           = bounded(spec.get('concurrency', defaults.concurrency), 'concurrency', MIN_CONCURRENCY, MAX_CONCURRENCY, int),
        rate                  = bounded(spec.get('rate', defaults.rate), 'rate', MIN_RATE, MAX_RATE, float),
        jitter_ms             = bounded(spec.get('jitter_ms', 0), 'jitter_ms', 0, MAX_JITTER_MS, int),
        timeout               = bounded(spec.get('timeout', defaults.timeout), 'timeout', MIN_TIMEOUT, MAX_TIMEOUT, int),
        retries               = bounded(spec.get('retries', defaults.retries), 'retries', 0, MAX_RETRIES, int),
        follow_redirects      = bool(spec.get('follow_redirects', False)),
        update_content_length = bool(spec.get('update_content_length', True)),
        auth_failures         = bounded(spec.get('auth_failures', defaults.auth_failures), 'auth_failures', 0, 1000, int),
        session_profile_id    = profile_of(spec.get('session_profile_id')),
        baseline              = bool(spec.get('baseline', True)),
    )


def profile_of(value: Any) -> Optional[int]:
    """
    Check the session account option.

    Raises:
        OptionsError: Not a positive id.
    """

    if value is None:
        return None

    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise OptionsError('session_profile_id', 'must be the id of a session account')

    return value
