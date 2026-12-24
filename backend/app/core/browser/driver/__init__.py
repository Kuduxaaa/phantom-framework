# Adapted from Botonomus 0.4.1 (`botonomus.cdp`), MIT License,
# Copyright (c) 2026 Botonomus contributors. See THIRD_PARTY_NOTICES.md.

"""
A small Chrome DevTools Protocol client on the standard library: one
socket per browser, a session per page, trusted input and a private
JavaScript world the page cannot see.
"""

from app.core.browser.driver.connection import CDPSession, Connection
from app.core.browser.driver.errors import DriverError, EvaluationError, NavigationError, ProtocolError, TargetClosedError
from app.core.browser.driver.page import Page


__all__ = ['CDPSession', 'Connection', 'DriverError', 'EvaluationError', 'NavigationError', 'Page', 'ProtocolError', 'TargetClosedError']
