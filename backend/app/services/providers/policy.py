"""
What a provider agent may do and when it must ask
(`docs/agents/permissions.md`, "Provider agents").

- Its grants are the user's choice (a preset or the matrix), read only by
  default. Phantom itself runs the provider's conversation plumbing, so a
  provider principal always holds `bridge` read, create and update on
  top. Of the Bridge tools only the interface control ones
  (`bridge.execute`: `ui_open`, `ui_highlight`, `ui_select`,
  `ui_navigate`) are offered, and only when the user granted
  `bridge.execute`; they ask like any other change unless
  `bridge.execute` is allowed without asking. The plumbing (inbox,
  replies, tasks, workspace context) is never offered.
- Anything other than reading waits for the user's approval, unless the
  user allowed that grant (`resource.action`) without asking. Tools
  annotated destructive ask too, unless their grant is allowed without
  asking as well: "allowed without asking" is the user's explicit choice.
- Tools that change the whole workstation (`workstation=True`) are never
  offered. The model may narrow the scope when granted.
"""

from typing import TYPE_CHECKING, Iterable, List

from app.core.agents.permissions import APPLICABLE, Action, GrantSet, Resource
from app.core.agents.presets import grants
from app.core.exceptions import InvalidValueError

if TYPE_CHECKING:
    from app.mcp.enforcement import Requirement


PROVIDER_BRIDGE = grants((Resource.BRIDGE, (Action.READ, Action.CREATE, Action.UPDATE)))

EXCLUDED_RESOURCES = frozenset({Resource.BRIDGE})

OFFERED_BRIDGE_ACTIONS = frozenset({Action.EXECUTE})

SENSITIVE_KINDS = frozenset({'flow', 'ws_session', 'ws_frame', 'repeater_send', 'file'})


def user_grants(stored: GrantSet) -> GrantSet:
    """
    The grants the user chose (as stored on the provider's token).
    """

    return stored


def principal_grants(stored: GrantSet) -> GrantSet:
    """
    The grants a provider principal acts with.
    """

    return stored.union(PROVIDER_BRIDGE)


def checked_auto_approve(chosen: GrantSet, keys: Iterable[str]) -> List[str]:
    """
    Validate "allowed without asking" grants: each `resource.action`
    must be applicable, granted and not `read` (reads never ask).

    Raises:
        InvalidValueError: An unknown, ungranted or read grant.
    """

    found = []

    for key in dict.fromkeys(keys):
        resource_name, _, action_name = key.partition('.')

        try:
            resource, action = Resource(resource_name), Action(action_name)

        except ValueError:
            raise InvalidValueError(f'Unknown grant {key}', details={'field': 'auto_approve', 'value': key}) from None

        if action == Action.READ or action not in APPLICABLE[resource]:
            raise InvalidValueError(f'{key} cannot be allowed without asking', details={'field': 'auto_approve', 'value': key})

        if not chosen.allows(resource, action):
            raise InvalidValueError(f'{key} is not granted', details={'field': 'auto_approve', 'value': key})

        found.append(key)

    return sorted(found)


def offered(need: 'Requirement') -> bool:
    """
    Whether a capability may be offered to a model at all.
    """

    if need.resource in EXCLUDED_RESOURCES:
        return need.resource == Resource.BRIDGE and need.action in OFFERED_BRIDGE_ACTIONS and not need.workstation

    return not need.workstation


def needs_approval(need: 'Requirement', destructive: bool, open_world: bool, auto_approve: Iterable[str]) -> bool:
    """
    Whether a call waits for the user.
    """

    if need.action == Action.READ and not open_world and not destructive:
        return False

    return f'{need.resource.value}.{need.action.value}' not in set(auto_approve)
