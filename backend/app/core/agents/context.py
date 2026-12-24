"""
The principal of the current unit of work.

One context variable holds the `Principal` a request runs for. The MCP
layer sets it for every tool call, resource read and listen stream from
the authenticated token (`app.mcp.principal`); code outside any agent call
sees None, which is the user of the interface.

`require` is the check services call where access depends on data only
they know (a global payload collection reached from a workspace, say); the
MCP wrapper calls the same check before every capability.
"""

from contextlib import contextmanager
from contextvars import ContextVar
from typing import Iterator, Optional

from app.core.agents.permissions import Resource, Action
from app.core.agents.principal import Principal, PrincipalKind


_PRINCIPAL: ContextVar[Optional[Principal]] = ContextVar('phantom_principal', default=None)

UNGRANTED_AGENT = Principal(PrincipalKind.AGENT, transport='in-process')


@contextmanager
def acting_as(principal: Optional[Principal]) -> Iterator[Optional[Principal]]:
    """
    Run the enclosed code for a principal.

    Args:
        principal: Principal, or None for the user.

    Yields:
        The principal; the previous one is restored on exit.
    """

    token = _PRINCIPAL.set(principal)

    try:
        yield principal

    finally:
        _PRINCIPAL.reset(token)


def agent_call(principal: Optional[Principal] = None):
    """
    Mark the enclosed code as running for an agent.

    Args:
        principal: The agent; an agent without grants by default, which
            is enough for the hard user-only rules.

    Returns:
        Context manager.
    """

    return acting_as(principal or UNGRANTED_AGENT)


def current_principal() -> Optional[Principal]:
    """
    The principal of the current code, or None for the user.
    """

    return _PRINCIPAL.get()


def in_agent_call() -> bool:
    """
    Whether the current code runs for an agent or the development mode.

    Returns:
        True inside an MCP tool or resource call.
    """

    principal = _PRINCIPAL.get()

    return principal is not None and principal.is_agent


def require(resource: Resource, action: Action) -> None:
    """
    Refuse an agent that lacks a grant or the workspace; the user passes.

    Args:
        resource: Resource touched.
        action: Action performed.

    Raises:
        PermissionDeniedError: `permission_denied`.
    """

    principal = _PRINCIPAL.get()

    if principal is not None:
        principal.check(resource, action)
