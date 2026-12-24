"""
Grant presets offered when a token is created or edited
(`docs/agents/permissions.md`, "Presets").

A preset is only a starting point: the token stores the resulting grant
set, and the interface shows a token whose grants match no preset as
"Custom". `read_only` is the default for new tokens. `full_access` is
every grant there is; the key `full_research` it replaced is still
accepted.
"""

from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple

from app.core.agents.permissions import Action, GrantSet, Resource


READ = (Action.READ,)

WRITE = (Action.READ, Action.CREATE, Action.UPDATE)


@dataclass(frozen=True)
class Preset:
    """
    A named grant set.

    Attributes:
        key: Stable identifier.
        label: Name shown in the interface.
        description: What the preset is for.
        grants: The grant set it stands for.
    """

    key:         str
    label:       str
    description: str
    grants:      GrantSet


def grants(*entries: Tuple[Resource, Tuple[Action, ...]]) -> GrantSet:
    """
    Build a grant set from (resource, actions) pairs.
    """

    return GrantSet({resource: frozenset(actions) for resource, actions in entries})


READ_ONLY = grants(
    (Resource.VAULT_META, READ),
    (Resource.HTTP_EVIDENCE, READ),
    (Resource.NOTES, READ),
    (Resource.FILES, READ),
    (Resource.FINDINGS, READ),
    (Resource.PAYLOADS, READ),
    (Resource.REPORTS, READ),
    (Resource.WORKSPACE, READ),
    (Resource.BRIDGE, (Action.READ, Action.CREATE)),
    (Resource.SKILLS, READ),
)

RESEARCH_ASSISTANT = READ_ONLY.union(grants(
    (Resource.NOTES, WRITE),
    (Resource.FILES, WRITE),
    (Resource.FINDINGS, WRITE),
    (Resource.PAYLOADS, WRITE),
    (Resource.WORKSPACE, WRITE),
    (Resource.BRIDGE, (*WRITE, Action.EXECUTE)),
))

TESTING_PARTNER = RESEARCH_ASSISTANT.union(grants(
    (Resource.REPORTS, WRITE),
    (Resource.TESTING, (*WRITE, Action.EXECUTE)),
))

REPORT_DRAFTING = READ_ONLY.union(grants(
    (Resource.REPORTS, WRITE),
    (Resource.FINDINGS, (Action.READ, Action.UPDATE)),
    (Resource.NOTES, WRITE),
    (Resource.BRIDGE, WRITE),
))

FULL_ACCESS = GrantSet.everything()

ALIASES: Dict[str, str] = {'full_research': 'full_access'}

PRESETS: Tuple[Preset, ...] = (
    Preset('read_only', 'Read only', 'Reads research data in every workspace; changes nothing.', READ_ONLY),
    Preset(
        'research_assistant',
        'Research assistant',
        'Reads, writes notes, files, findings, payloads, tags, bookmarks and views, and controls the interface. No testing, no deletes.',
        RESEARCH_ASSISTANT,
    ),
    Preset(
        'testing_partner',
        'Testing partner',
        'A research assistant that also drafts reports and tests in scope: Repeater, Intruder and scans. No unmasked secrets, scope changes or deletes.',
        TESTING_PARTNER,
    ),
    Preset(
        'report_drafting',
        'Report drafting',
        'Reads, drafts reports and notes and triages findings. No testing, no deletes.',
        REPORT_DRAFTING,
    ),
    Preset(
        'full_access',
        'Full access',
        'Everything: active testing, unmasked secrets, workspace and scope changes, deleting history, finalising and exporting reports.',
        FULL_ACCESS,
    ),
)

DEFAULT_PRESET = 'read_only'


def preset(key: str) -> Preset:
    """
    One preset by key.

    Raises:
        KeyError: Unknown preset.
    """

    key = ALIASES.get(key, key)

    for item in PRESETS:
        if item.key == key:
            return item

    raise KeyError(key)


def matching_preset(value: GrantSet) -> Optional[str]:
    """
    The key of the preset with exactly these grants, if any.
    """

    return next((item.key for item in PRESETS if item.grants == value), None)


def describe() -> List[Dict[str, object]]:
    """
    Every preset in plain form, for the interface.
    """

    return [
        {'key': item.key, 'label': item.label, 'description': item.description, 'grants': item.grants.to_json()}
        for item in PRESETS
    ]
