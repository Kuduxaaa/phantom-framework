"""
Where an attack request may go.

Every request (and, with `follow_redirects`, every hop) is checked
before it is sent:

- the destination host must be in the workspace scope, read again with
  every result write, so a narrowed scope applies while the attack runs;
- a Host header must name an in-scope host too, so a payload cannot
  move the request to another virtual host out of scope;
- for an attack an agent created or started, the workstation's own
  settings, retention, prune and MCP endpoints on a loopback address are
  refused, exactly like an agent's replay (`app.core.workstation`); the path is
  also checked after resolving dot segments and percent-encoding, since
  a payload controls it.

A refused request is not sent; its result records why.
"""

import posixpath

from typing import Callable, Optional
from urllib.parse import unquote, urlsplit, urlunsplit

from app.core.exceptions import PermissionDeniedError
from app.core.intruder import OutgoingRequest
from app.core.scope import ScopePolicy
from app.core.scope_resolve import resolved_refusal
from app.core.workstation import refuse_workstation_control


def normalized(url: str) -> str:
    """
    A URL with its path percent-decoded and its dot segments resolved.
    """

    parts = urlsplit(url)
    path = posixpath.normpath('/' + unquote(parts.path).lstrip('/'))

    return urlunsplit((parts.scheme, parts.netloc, path, parts.query, ''))


class Destinations:
    """
    The destination checks of one run.

    Attributes:
        scope: Workspace scope in effect.
    """

    def __init__(self, scope: ScopePolicy, agent: bool, api_prefix: str, admission: Optional[Callable[[], Optional[str]]] = None):
        self.scope = scope
        self._agent = agent
        self._api_prefix = api_prefix
        self._admission = admission

    def update(self, scope: ScopePolicy) -> None:
        """
        Apply a re-read scope.
        """

        self.scope = scope

    def check(self, host: str, url: str, admit: bool = True) -> Optional[str]:
        """
        Why a destination is refused; an allowed one is admitted (counted
        against the engagement's daily budget) unless `admit` is False.
        The sender's hook calls it for every request it is about to send,
        redirects included; preparing a request checks without admitting.

        Args:
            host: Destination host.
            url: Absolute URL.
            admit: Ask the engagement gate too.

        Returns:
            The reason, or None when it may be sent.
        """

        if not self.scope.allows(url):
            return f'Out of scope: {self.scope.refused_name(url)} is not in the workspace scope; the request was not sent'

        if self._agent:
            try:
                refuse_workstation_control(url, self._api_prefix)
                refuse_workstation_control(normalized(url), self._api_prefix)

            except PermissionDeniedError as error:
                return f'{error.message}; the request was not sent'

            except ValueError:
                return 'The URL cannot be checked; the request was not sent'

        refused = self._admission() if admit and self._admission is not None else None

        return f'{refused}; the request was not sent' if refused else None

    async def resolved(self, host: str) -> Optional[str]:
        """
        Why a destination is refused because of where its name resolves
        now (an excluded address or range), checked before every send.
        """

        reason = await resolved_refusal(self.scope, host)

        return f'Out of scope: {reason}; the request was not sent' if reason else None

    def request(self, request: OutgoingRequest) -> Optional[str]:
        """
        Why a request is refused, Host header included.
        """

        reason = self.check(request.host, request.url, admit=False)

        outside = next((host for host in request.named_hosts if not self.scope.covers_host(host)), None)

        if reason is None and outside is not None:
            return f'Out of scope: the Host header names {outside}, which is not in the workspace scope; the request was not sent'

        return reason

