"""
Who the current unit of work acts for, and the one place access is
decided (`docs/agents/permissions.md`, "Enforcement").

A `Principal` is built by the backend from an authenticated credential,
never from anything a client says about itself. The user of the
interface is a principal too (`USER`), and is never restricted by grants;
an agent (`AGENT`) has exactly its token's grants, and the
development mode (`DEV`) has every grant. Agents and the
development mode both count as "agent calls" for the hard user-only
rules in the services (`app.core.redaction.channel.in_agent_call`).
"""

from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, Optional, Tuple

from app.core.agents.permissions import Action, GrantSet, Resource
from app.core.exceptions import PermissionDeniedError


class PrincipalKind(str, Enum):
    """
    Kinds of principal.
    """

    USER  = 'user'
    AGENT = 'agent'
    DEV   = 'dev'


@dataclass(frozen=True)
class Principal:
    """
    The authenticated actor of one request.

    Attributes:
        kind: User, agent or development mode.
        grants: What it may do.
        agent_id: Registry id of the agent, when known.
        token_id: Token it authenticated with.
        token_label: Non-secret token prefix for logs (`phm_pat_<lookup>…`).
        transport: How it reached Phantom (`mcp`, `rest`, `in-process`).
        cleared: The user already approved this very call, or lets the
            conversation run without asking; set by Phantom per call.
        prompted: Phantom asks the user itself when a call needs approval
            (the built-in agent), so no request is left in Settings.
        work: Ids of the team work it acts in (`team_run_id`,
            `team_step_id`), written to the audit with every call.
    """

    kind:        PrincipalKind
    grants:      GrantSet = field(default_factory=GrantSet)
    agent_id:    Optional[int] = None
    token_id:    Optional[int] = None
    token_label: Optional[str] = None
    transport:   str = 'mcp'
    cleared:     bool = False
    prompted:    bool = False
    work:        Tuple[Tuple[str, int], ...] = ()

    @property
    def is_agent(self) -> bool:
        """
        Whether hard user-only rules apply (agents and development mode).
        """

        return self.kind != PrincipalKind.USER

    def allows(self, resource: Resource, action: Action) -> bool:
        """
        Whether the grants allow an action (always true for the user and
        the development mode).
        """

        return self.kind != PrincipalKind.AGENT or self.grants.allows(resource, action)

    def with_agent(self, agent_id: int) -> 'Principal':
        """
        The same principal attributed to a registry agent.
        """

        return Principal(
            kind        = self.kind,
            grants      = self.grants,
            agent_id    = agent_id,
            token_id    = self.token_id,
            token_label = self.token_label,
            transport   = self.transport,
            cleared     = self.cleared,
            prompted    = self.prompted,
            work        = self.work,
        )

    def check(self, resource: Resource, action: Action) -> None:
        """
        Refuse unless the action is granted.

        Args:
            resource: Resource touched.
            action: Action performed.

        Raises:
            PermissionDeniedError: `permission_denied` with
                details {resource, action}.
        """

        if not self.allows(resource, action):
            raise PermissionDeniedError(
                f'This token is not granted {resource.value}.{action.value}',
                details = denial(resource, action),
            )


def denial(resource: Resource, action: Action) -> Dict[str, Any]:
    """
    The details of a `permission_denied` error.
    """

    return {'resource': resource.value, 'action': action.value}


USER = Principal(PrincipalKind.USER, transport='rest')

DEV = Principal(PrincipalKind.DEV, grants=GrantSet.everything(), token_label='dev mode')
