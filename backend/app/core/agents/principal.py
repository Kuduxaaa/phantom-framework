"""
Who the current unit of work acts for, and the one place access is
decided (`docs/agents/permissions.md`, "Enforcement").

A `Principal` is built by the backend from an authenticated credential,
never from anything a client says about itself. The user of the
interface is a principal too (`USER`), and is never restricted by grants;
an agent (`AGENT`) has exactly its token's grants and vaults, and the
development mode (`DEV`) has every grant on every vault. Agents and the
development mode both count as "agent calls" for the hard user-only
rules in the services (`app.core.redaction.channel.in_agent_call`).
"""

from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, FrozenSet, Optional, Tuple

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
        vault_ids: Vaults it may touch, or None for every vault.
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
    vault_ids:   Optional[FrozenSet[int]] = frozenset()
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

    @property
    def all_vaults(self) -> bool:
        """
        Whether every vault, including future ones, is permitted.
        """

        return self.kind != PrincipalKind.AGENT or self.vault_ids is None

    def reaches(self, vault_id: Optional[int]) -> bool:
        """
        Whether a vault is permitted (None means "no vault": permitted).
        """

        if vault_id is None or self.all_vaults:
            return True

        return vault_id in (self.vault_ids or frozenset())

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
            vault_ids   = self.vault_ids,
            agent_id    = agent_id,
            token_id    = self.token_id,
            token_label = self.token_label,
            transport   = self.transport,
            cleared     = self.cleared,
            prompted    = self.prompted,
            work        = self.work,
        )

    def check(self, resource: Resource, action: Action, vault_id: Optional[int] = None) -> None:
        """
        Refuse unless the vault is permitted and the action granted.

        Args:
            resource: Resource touched.
            action: Action performed.
            vault_id: Vault touched, if any.

        Raises:
            PermissionDeniedError: `permission_denied` with
                details {resource, action, vault_id, reason}.
        """

        if not self.reaches(vault_id):
            raise PermissionDeniedError(
                f'This token has no access to workspace {vault_id}',
                details = denial(resource, action, vault_id, 'vault'),
            )

        if not self.allows(resource, action):
            raise PermissionDeniedError(
                f'This token is not granted {resource.value}.{action.value}',
                details = denial(resource, action, vault_id, 'grant'),
            )

    def require_all_vaults(self, resource: Resource, action: Action) -> None:
        """
        Refuse unless every vault is permitted: workstation-wide changes
        (a new vault, the proxy listener, intercept rules) affect every
        vault, so a token limited to some vaults cannot make them.

        Raises:
            PermissionDeniedError: The token is limited to some vaults.
        """

        if not self.all_vaults:
            raise PermissionDeniedError(
                'This change affects every workspace; it needs a token permitted on all workspaces',
                details = denial(resource, action, None, 'all_vaults'),
            )


def denial(resource: Resource, action: Action, vault_id: Optional[int], reason: str) -> Dict[str, Any]:
    """
    The details of a `permission_denied` error.
    """

    return {'resource': resource.value, 'action': action.value, 'vault_id': vault_id, 'reason': reason}


USER = Principal(PrincipalKind.USER, vault_ids=None, transport='rest')

DEV = Principal(PrincipalKind.DEV, grants=GrantSet.everything(), vault_ids=None, token_label='dev mode')
