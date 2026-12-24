"""
The access decision made before every MCP capability
(`docs/agents/permissions.md`, "Enforcement").

Every tool and resource declares a `Requirement`: the resource and the
action it needs, checked against the grants of the calling token.
"""

from dataclasses import dataclass
from typing import Any, Dict, Mapping, Optional, Tuple

from app.core.agents.permissions import Action, Resource
from app.core.agents.principal import Principal
from app.core.exceptions import AuthenticationError


REF_LIMIT = 20


@dataclass(frozen=True)
class Requirement:
    """
    What one capability needs.

    Attributes:
        resource: Resource touched.
        action: Action performed.
        workstation: It works the workstation itself (proxy, interception,
            global settings, another agent's inbox) rather than the
            research; such tools are never offered to a model provider.
    """

    resource:    Resource
    action:      Action
    workstation: bool = False

    @property
    def label(self) -> str:
        """
        `resource.action`, as shown in tool metadata and the parity matrix.
        """

        return f'{self.resource.value}.{self.action.value}'


def requirement(requires: Optional[Tuple[Resource, Action]], workstation: bool = False) -> Requirement:
    """
    Build a requirement; every capability must declare one.

    Raises:
        TypeError: `requires` is missing or not (Resource, Action).
    """

    if not requires or len(requires) != 2 or not isinstance(requires[0], Resource) or not isinstance(requires[1], Action):
        raise TypeError('Every MCP capability must declare requires=(Resource, Action)')

    return Requirement(requires[0], requires[1], workstation)


def authorize(principal: Optional[Principal], requirement: Requirement) -> None:
    """
    Decide one call.

    Args:
        principal: Principal of the call (None: not authenticated).
        requirement: What the capability needs.

    Raises:
        AuthenticationError: No principal (fail closed).
        PermissionDeniedError: The grant is missing.
    """

    if principal is None:
        raise AuthenticationError('This call is not authenticated')

    principal.check(requirement.resource, requirement.action)


def object_refs(arguments: Mapping[str, Any]) -> Dict[str, Any]:
    """
    The ids of the objects a call names, for the audit trail: `*_id`
    and `*_ids` arguments only, never other arguments or content.
    """

    refs: Dict[str, Any] = {}

    for key, value in arguments.items():
        if key.endswith('_id') and isinstance(value, (int, str)) and not isinstance(value, bool):
            refs[key] = value if isinstance(value, int) else str(value)[:64]

        elif key.endswith('_ids') and isinstance(value, (list, tuple)):
            refs[key] = [item for item in value if isinstance(item, int)][:REF_LIMIT]

    return refs
