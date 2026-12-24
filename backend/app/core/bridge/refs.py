"""
Research references carried by messages, tasks and the workspace context.

A reference names an object (`{kind, id, revision_id?}`); it never copies
it. A `skill` reference (string id) is a skill the user picked for the
turn; the agent loads it itself with `skill_get`. Each kind belongs to the resource whose read grant an agent needs to
see it, so a reference to an object the agent may not read is dropped from
what that agent receives (`visible_refs`).
"""

from typing import Any, Dict, Iterable, List, Optional, Union

from pydantic import BaseModel, ConfigDict, Field, model_validator

from app.core.agents.permissions import Action, Resource
from app.core.agents.principal import Principal


KIND_RESOURCES: Dict[str, Resource] = {
    'workspace':              Resource.ENGAGEMENT,
    'target':             Resource.ENGAGEMENT,
    'scan':               Resource.ENGAGEMENT,
    'flow':               Resource.HTTP_EVIDENCE,
    'ws_session':         Resource.HTTP_EVIDENCE,
    'ws_frame':           Resource.HTTP_EVIDENCE,
    'repeater_send':      Resource.HTTP_EVIDENCE,
    'note':               Resource.NOTES,
    'note_folder':        Resource.NOTES,
    'file':               Resource.FILES,
    'finding':            Resource.FINDINGS,
    'report':             Resource.REPORTS,
    'report_section':     Resource.REPORTS,
    'payload_collection': Resource.PAYLOADS,
    'asset':              Resource.WORKSPACE,
    'comparison':         Resource.WORKSPACE,
    'repeater':           Resource.WORKSPACE,
    'repeater_tab':       Resource.WORKSPACE,
    'tag':                Resource.WORKSPACE,
    'view':               Resource.WORKSPACE,
    'attack':             Resource.TESTING,
    'conversation':       Resource.BRIDGE,
    'message':            Resource.BRIDGE,
    'task':               Resource.BRIDGE,
    'skill':              Resource.SKILLS,
}

MODULE_RESOURCES: Dict[str, Resource] = {
    'overview':    Resource.ENGAGEMENT,
    'targets':     Resource.ENGAGEMENT,
    'scans':       Resource.ENGAGEMENT,
    'proxy':       Resource.HTTP_EVIDENCE,
    'history':     Resource.HTTP_EVIDENCE,
    'intercept':   Resource.HTTP_EVIDENCE,
    'websocket':   Resource.HTTP_EVIDENCE,
    'notes':       Resource.NOTES,
    'files':       Resource.FILES,
    'findings':    Resource.FINDINGS,
    'reports':     Resource.REPORTS,
    'payloads':    Resource.PAYLOADS,
    'assets':      Resource.WORKSPACE,
    'comparer':    Resource.WORKSPACE,
    'repeater':    Resource.WORKSPACE,
    'intruder':    Resource.TESTING,
    'signatures':  Resource.TESTING,
    'agent':       Resource.BRIDGE,
    'settings':    Resource.ENGAGEMENT,
}
"""
The resource whose read grant an agent needs to see a module's filters,
state and visible rows. Unknown modules need `engagement.read`.
"""


RefId = Union[int, str]


class Ref(BaseModel):
    """
    One research reference.

    Attributes:
        kind: Object kind (`KIND_RESOURCES`).
        id: Object id (a number, or a short string id).
        revision_id: Revision, for versioned objects.
    """

    model_config = ConfigDict(extra='forbid')

    kind:        str = Field(min_length=1, max_length=32, pattern=r'^[a-z_]+$')
    id:          RefId = Field(union_mode='left_to_right')
    revision_id: Optional[int] = Field(default=None, ge=1)

    @model_validator(mode='after')
    def checked(self) -> 'Ref':
        """
        Bound string ids; refuse unknown kinds.

        Raises:
            ValueError: Unknown kind or an over-long id.
        """

        if self.kind not in KIND_RESOURCES:
            raise ValueError(f'unknown reference kind {self.kind}')

        if isinstance(self.id, str) and not 0 < len(self.id) <= 64:
            raise ValueError('reference ids are 1 to 64 characters')

        return self

    def record(self) -> Dict[str, Any]:
        """
        Plain representation without empty fields.
        """

        return self.model_dump(exclude_none=True)


RefList = List[Ref]


def module_resource(module: Optional[str]) -> Resource:
    """
    The resource a module's on-screen data belongs to.
    """

    return MODULE_RESOURCES.get((module or '').split('/', 1)[0], Resource.ENGAGEMENT)


def ref_allowed(principal: Optional[Principal], kind: str) -> bool:
    """
    Whether a principal may see references of a kind (the user and the
    development mode see all).
    """

    resource = KIND_RESOURCES.get(kind)

    if resource is None:
        return False

    return principal is None or principal.allows(resource, Action.READ)


def visible_refs(principal: Optional[Principal], refs: Optional[Iterable[Dict[str, Any]]]) -> List[Dict[str, Any]]:
    """
    The references of a stored list a principal may see.

    Args:
        principal: Reader, or None for the user.
        refs: Stored references.

    Returns:
        The references whose kind the reader may read.
    """

    return [dict(ref) for ref in refs or [] if isinstance(ref, dict) and ref_allowed(principal, str(ref.get('kind')))]


def stored_refs(refs: Optional[Iterable[Ref]]) -> List[Dict[str, Any]]:
    """
    Validated references as stored JSON.
    """

    return [ref.record() for ref in refs or []]
