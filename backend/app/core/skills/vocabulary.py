"""
The closed vocabularies of a skill: categories, scopes, origins, the
modules and object kinds `applies_to` may name, and the grants
`requires_grants` may list.

Modules and object kinds are the ones the workspace context knows
(`app.core.bridge.refs`), so a skill can only be bound to places that
exist. Grants are the grantable `resource.action` pairs of the permission
model (`app.core.agents.permissions`).
"""

import enum

from typing import FrozenSet, Optional, Tuple

from app.core.agents.permissions import APPLICABLE, Action, Resource
from app.core.bridge.refs import KIND_RESOURCES, MODULE_RESOURCES


class SkillScope(str, enum.Enum):
    """
    Where a skill lives.
    """

    BUILTIN = 'builtin'
    GLOBAL  = 'global'


class SkillOrigin(str, enum.Enum):
    """
    Where a skill's content came from (`provenance.origin`).
    """

    BUILTIN = 'builtin'
    USER    = 'user'
    AGENT   = 'agent'
    IMPORT  = 'import'


CATEGORIES: Tuple[Tuple[str, str], ...] = (
    ('research-methodology',    'Research methodology'),
    ('authorization-and-scope', 'Authorization and scope'),
    ('defensive-appsec',        'Defensive application security'),
    ('threat-modeling',         'Threat modeling'),
    ('secure-code-review',      'Secure code review'),
    ('asset-classification',    'Asset classification'),
    ('evidence-integrity',      'Evidence collection and integrity'),
    ('finding-validation',      'Finding validation'),
    ('severity-assessment',     'Severity assessment'),
    ('duplicate-review',        'Duplicate review'),
    ('remediation',             'Remediation guidance'),
    ('regression-verification', 'Regression verification'),
    ('research-memory',         'Research documentation and memory'),
    ('reporting',               'Professional reporting'),
    ('custom',                  'Custom'),
)
"""
Category id and label, in the order the library shows them.
"""

CATEGORY_IDS: FrozenSet[str] = frozenset(key for key, _ in CATEGORIES)

MODULES: FrozenSet[str] = frozenset(MODULE_RESOURCES)

OBJECT_KINDS: FrozenSet[str] = frozenset(KIND_RESOURCES)

CONFIG_TYPES: FrozenSet[str] = frozenset({'enum', 'bool', 'int', 'string'})


def category_label(key: str) -> str:
    """
    The label of a category id, the id itself when unknown.
    """

    return dict(CATEGORIES).get(key, key)


def parse_grant(text: str) -> Optional[Tuple[Resource, Action]]:
    """
    A `resource.action` grant, when it is one the permission model can
    grant.

    Args:
        text: E.g. `findings.read`.

    Returns:
        (resource, action), or None when unknown or not applicable.
    """

    resource_name, _, action_name = (text or '').partition('.')

    try:
        resource = Resource(resource_name)
        action = Action(action_name)

    except ValueError:
        return None

    return (resource, action) if action in APPLICABLE[resource] else None
