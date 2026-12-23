"""
Attack schemas (`docs/guides/intruder.md`).
"""

from typing import Annotated, Any, Dict, List, Literal, Optional

from pydantic import Field, StringConstraints

from app.core.intruder.limits import MAX_MATCHERS, MAX_NAME_LENGTH, MAX_TEMPLATE_CHARS
from app.schemas.common import ReadSchema, UTCDateTime
from app.schemas.intruder.config import MAX_SETS, Exact, MatcherSpec, PayloadSetSpec, RunOptionsSpec


Strategy = Literal['sniper', 'battering_ram', 'pitchfork', 'cluster_bomb']

Status = Literal['draft', 'running', 'paused', 'completed', 'cancelled', 'failed']

Scheme = Literal['http', 'https']

AttackName = Annotated[str, StringConstraints(min_length=1, max_length=MAX_NAME_LENGTH, strip_whitespace=True)]

TemplateText = Annotated[str, StringConstraints(max_length=MAX_TEMPLATE_CHARS)]

HostName = Annotated[str, StringConstraints(min_length=1, max_length=255, strip_whitespace=True)]

Port = Annotated[int, Field(ge=1, le=65535)]


class AttackCreate(Exact):
    """
    A new attack (a draft).

    Give either `template` with `scheme`, `host` and `port`, or `flow_id`
    to start from a request in history (its template, escaped, and its
    endpoint; `template` then replaces the request text if also given).
    `auto_mark` marks the suggested positions when the template has none.
    """

    name:         Optional[AttackName] = None
    flow_id:      Optional[int] = None
    scheme:       Optional[Scheme] = None
    host:         Optional[HostName] = None
    port:         Optional[Port] = None
    template:     Optional[TemplateText] = None
    auto_mark:    bool = False
    strategy:     Strategy = 'sniper'
    payload_sets: List[PayloadSetSpec] = Field(default_factory=list, max_length=MAX_SETS)
    matchers:     List[MatcherSpec] = Field(default_factory=list, max_length=MAX_MATCHERS)
    options:      RunOptionsSpec = Field(default_factory=RunOptionsSpec)


class AttackUpdate(Exact):
    """
    Changes to an attack; omitted fields are unchanged. Only a draft's
    configuration may change; the name may change at any time.
    """

    name:         Optional[AttackName] = None
    scheme:       Optional[Scheme] = None
    host:         Optional[HostName] = None
    port:         Optional[Port] = None
    template:     Optional[TemplateText] = None
    strategy:     Optional[Strategy] = None
    payload_sets: Optional[List[PayloadSetSpec]] = Field(default=None, max_length=MAX_SETS)
    matchers:     Optional[List[MatcherSpec]] = Field(default=None, max_length=MAX_MATCHERS)
    options:      Optional[RunOptionsSpec] = None


class PositionRead(ReadSchema):
    """
    One insertion point: byte offsets into the clean request (what is
    sent) and character offsets (what an editor highlights).
    """

    name:       str
    start:      int
    end:        int
    char_start: int
    char_end:   int
    base:       str


class AttackSummary(ReadSchema):
    """
    An attack in lists and events, without its configuration.

    `rate` is the achieved requests per second while running; `active`
    is true while a run still has requests in flight or results to write
    (a paused attack finishing its last requests).
    """

    id:             int
    vault_id:       int
    name:           str
    status:         Status
    actor:          Literal['user', 'agent']
    strategy:       Strategy
    source_flow_id: Optional[int] = None
    scheme:         str
    host:           str
    port:           int
    total:          int
    sent:           int
    errors:         int
    matched:        int
    next_index:     int
    rate:           Optional[float] = None
    active:         bool = False
    error:          Optional[str] = None
    started_at:     Optional[UTCDateTime] = None
    finished_at:    Optional[UTCDateTime] = None
    created_at:     Optional[UTCDateTime] = None
    updated_at:     Optional[UTCDateTime] = None


class AttackRead(AttackSummary):
    """
    An attack with its configuration.
    """

    template:     str
    positions:    List[PositionRead]
    payload_sets: List[Dict[str, Any]]
    matchers:     List[Dict[str, Any]]
    options:      Dict[str, Any]


class PositionsRequest(Exact):
    """
    A marked template to parse.
    """

    template: TemplateText


class Suggestion(ReadSchema):
    """
    A suggested position: character offsets into the clean request. A
    `path` suggestion is an id-looking path segment, keyed by the segment
    before it.
    """

    kind:  Literal['path', 'query', 'form', 'json', 'cookie']
    key:   str
    start: int
    end:   int
    value: str


class PositionsPreview(ReadSchema):
    """
    A parsed template, its suggestions, and the clean request marked with
    the suggestions (`auto`).
    """

    text:        str
    positions:   List[PositionRead]
    suggestions: List[Suggestion]
    auto:        str


class IntruderSettings(Exact):
    """
    What agents may do with Intruder: `allowed` (create, estimate, start,
    pause, cancel and read attacks within the agent quotas) or `preview`
    (create and estimate; starting is refused). User only.
    """

    agents: Literal['allowed', 'preview'] = 'allowed'
