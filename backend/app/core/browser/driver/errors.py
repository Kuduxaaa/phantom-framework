# Adapted from Botonomus 0.4.1 (`botonomus.cdp`), MIT License,
# Copyright (c) 2026 Botonomus contributors. See THIRD_PARTY_NOTICES.md.

"""Errors raised by the CDP driver. All derive from ``DriverError``."""

from app.core.exceptions import PhantomError


class DriverError(PhantomError):
    """Base of every browser driver error."""

    code = 'browser_error'


class ProtocolError(DriverError):
    """The browser rejected a CDP command.

    Attributes:
        method: The CDP method that failed.
        cdp_code: The protocol error code, if the browser supplied one.
    """

    def __init__(self, method: str, error: dict[str, object]) -> None:
        super().__init__(f"{method}: {error.get('message', 'error')} ({error.get('code')})")
        self.method = method
        self.cdp_code = error.get("code")


class TargetClosedError(DriverError, ConnectionError):
    """The connection or target session went away while a command was pending."""


class NavigationError(DriverError):
    """The browser reported a navigation failure."""


class EvaluationError(DriverError):
    """JavaScript threw during evaluation."""


class TimeoutError_(DriverError, TimeoutError):
    """A page operation did not complete within its timeout.

    Subclasses the built-in `TimeoutError`, so ``except TimeoutError`` works.
    """
