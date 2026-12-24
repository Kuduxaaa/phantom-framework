"""
What an agent may do: resources, actions and validated grant sets
(`docs/agents/permissions.md`).

A grant set maps a resource to the actions allowed on it. Not every action
applies to every resource (sensitive data can only be read, a vault's
metadata is never "executed", skills are only ever read: creating,
editing, enabling and importing them are user actions); `APPLICABLE` lists what may be granted and
`GrantSet.parse` refuses anything else, so a stored grant can never mean
more than the matrix in the interface shows.
"""

from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, FrozenSet, Iterable, Iterator, List, Mapping, Tuple

from app.core.exceptions import InvalidValueError


class Resource(str, Enum):
    """
    What a capability touches.
    """

    VAULT_META      = 'vault_meta'
    HTTP_EVIDENCE   = 'http_evidence'
    NOTES           = 'notes'
    FILES           = 'files'
    FINDINGS        = 'findings'
    PAYLOADS        = 'payloads'
    PAYLOADS_GLOBAL = 'payloads_global'
    REPORTS         = 'reports'
    WORKSPACE       = 'workspace'
    SENSITIVE       = 'sensitive'
    TESTING         = 'testing'
    BRIDGE          = 'bridge'
    SKILLS          = 'skills'


class Action(str, Enum):
    """
    What a capability does to its resource.
    """

    READ    = 'read'
    CREATE  = 'create'
    UPDATE  = 'update'
    DELETE  = 'delete'
    EXPORT  = 'export'
    EXECUTE = 'execute'


CRUD = (Action.READ, Action.CREATE, Action.UPDATE, Action.DELETE)

APPLICABLE: Dict[Resource, Tuple[Action, ...]] = {
    Resource.VAULT_META:      CRUD,
    Resource.HTTP_EVIDENCE:   (*CRUD, Action.EXPORT),
    Resource.NOTES:           (*CRUD, Action.EXPORT),
    Resource.FILES:           (*CRUD, Action.EXPORT),
    Resource.FINDINGS:        (*CRUD, Action.EXPORT),
    Resource.PAYLOADS:        (*CRUD, Action.EXPORT),
    Resource.PAYLOADS_GLOBAL: (*CRUD, Action.EXPORT),
    Resource.REPORTS:         (*CRUD, Action.EXPORT),
    Resource.WORKSPACE:       CRUD,
    Resource.SENSITIVE:       (Action.READ,),
    Resource.TESTING:         (*CRUD, Action.EXECUTE),
    Resource.BRIDGE:          (*CRUD, Action.EXECUTE),
    Resource.SKILLS:          (Action.READ,),
}


@dataclass(frozen=True)
class GrantSet:
    """
    Immutable, validated mapping of resource to allowed actions.

    Attributes:
        grants: Resource -> actions; resources without actions are absent.
    """

    grants: Mapping[Resource, FrozenSet[Action]] = field(default_factory=dict)

    @classmethod
    def parse(cls, raw: Mapping[str, Iterable[str]]) -> 'GrantSet':
        """
        Validate grants given as plain strings (API input, stored JSON).

        Args:
            raw: {resource: [action, ...]}.

        Returns:
            The grant set.

        Raises:
            InvalidValueError: A resource or action is unknown, or the
                action does not apply to the resource.
        """

        grants: Dict[Resource, FrozenSet[Action]] = {}

        for resource_name, action_names in (raw or {}).items():
            try:
                resource = Resource(resource_name)
                actions = frozenset(Action(name) for name in action_names)

            except ValueError:
                raise InvalidValueError(
                    f'Unknown grant {resource_name}: {sorted(action_names)}',
                    details = {'field': 'grants', 'resource': resource_name},
                ) from None

            refused = actions - set(APPLICABLE[resource])

            if refused:
                raise InvalidValueError(
                    f'{resource.value} cannot be granted {", ".join(sorted(action.value for action in refused))}',
                    details = {'field': 'grants', 'resource': resource.value, 'actions': sorted(a.value for a in refused)},
                )

            if actions:
                grants[resource] = actions

        return cls(grants)

    @classmethod
    def everything(cls) -> 'GrantSet':
        """
        Every applicable action on every resource.
        """

        return cls({resource: frozenset(actions) for resource, actions in APPLICABLE.items()})

    def allows(self, resource: Resource, action: Action) -> bool:
        """
        Whether the set grants an action on a resource.
        """

        return action in self.grants.get(resource, frozenset())

    def intersection(self, other: 'GrantSet') -> 'GrantSet':
        """
        What both sets grant.
        """

        shared = {resource: frozenset(actions & other.grants.get(resource, frozenset())) for resource, actions in self.grants.items()}

        return GrantSet({resource: actions for resource, actions in shared.items() if actions})

    def union(self, other: 'GrantSet') -> 'GrantSet':
        """
        Both sets combined.
        """

        merged = {resource: set(actions) for resource, actions in self.grants.items()}

        for resource, actions in other.grants.items():
            merged.setdefault(resource, set()).update(actions)

        return GrantSet({resource: frozenset(actions) for resource, actions in merged.items()})

    def __iter__(self) -> Iterator[Tuple[Resource, FrozenSet[Action]]]:
        """
        Resources in declaration order with their actions.
        """

        for resource in Resource:
            if resource in self.grants:
                yield resource, self.grants[resource]

    def to_json(self) -> Dict[str, List[str]]:
        """
        Plain representation, resources and actions in declaration order.
        """

        return {
            resource.value: [action.value for action in Action if action in actions]
            for resource, actions in self
        }

    def __eq__(self, other: Any) -> bool:
        """
        Equal when the same actions are granted.
        """

        return isinstance(other, GrantSet) and self.to_json() == other.to_json()

    def __hash__(self) -> int:
        """
        Hash of the plain representation.
        """

        return hash(tuple((key, tuple(value)) for key, value in self.to_json().items()))


def applicable_matrix() -> Dict[str, List[str]]:
    """
    The grantable actions per resource, for the interface's matrix.
    """

    return {resource.value: [action.value for action in actions] for resource, actions in APPLICABLE.items()}
