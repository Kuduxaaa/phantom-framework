"""
Connections API schemas: personal access tokens, agents, the audit trail
and the connection status (`docs/agents/authentication.md`).

A token's plaintext appears in exactly one schema, `TokenIssued`, which
only the create and rotate endpoints return.
"""

from datetime import datetime, timezone
from typing import Annotated, Any, Dict, List, Literal, Optional

from pydantic import AfterValidator, BaseModel, ConfigDict, Field


def as_utc(value: Optional[datetime]) -> Optional[datetime]:
    """
    A stored time as UTC-aware: SQLite returns naive UTC values, which a
    browser would otherwise read as local time.
    """

    if value is None or value.tzinfo is not None:
        return value

    return value.replace(tzinfo=timezone.utc)


Instant = Annotated[Optional[datetime], AfterValidator(as_utc)]


Grants = Dict[str, List[str]]

TokenStatus = Literal['active', 'expired', 'revoked']

AgentStatus = Literal['disconnected', 'connecting', 'connected', 'degraded', 'expired', 'revoked']

Outcome = Literal['ok', 'denied', 'error']


class TokenCreate(BaseModel):
    """
    A new token. Grants default to the `preset` (Read only unless given);
    `expires_at` null
    means the token never expires.
    """

    model_config = ConfigDict(extra='forbid')

    name:        str = Field(min_length=1, max_length=120)
    description: Optional[str] = Field(default=None, max_length=2000)
    preset:      Optional[str] = Field(default=None, max_length=40)
    grants:      Optional[Grants] = None
    expires_at:  Optional[datetime] = None


class TokenUpdate(BaseModel):
    """
    Changes to a token; omitted fields keep their value.
    """

    model_config = ConfigDict(extra='forbid')

    name:        Optional[str] = Field(default=None, min_length=1, max_length=120)
    description: Optional[str] = Field(default=None, max_length=2000)
    grants:      Optional[Grants] = None
    expires_at:  Optional[datetime] = None


class TokenRead(BaseModel):
    """
    A token as listed: never its secret, only the `phm_pat_<lookup>…`
    prefix.
    """

    id:              int
    name:            str
    description:     Optional[str]
    prefix:          str
    status:          TokenStatus
    grants:          Grants
    preset:          Optional[str]
    created_at:      Instant
    expires_at:      Instant
    last_used_at:    Instant
    last_used_ip:    Optional[str]
    revoked_at:      Instant
    revoked_reason:  Optional[str]
    rotated_from_id: Optional[int]
    agent_count:     int


class TokenIssued(BaseModel):
    """
    A created or rotated token with its plaintext, shown once.
    """

    token:     TokenRead
    plaintext: str


class ProviderBrief(BaseModel):
    """
    The model provider behind a provider agent.
    """

    id:    int
    kind:  str
    model: Optional[str]
    mode:  str


class AgentRead(BaseModel):
    """
    One agent: what it declared about itself next to what its token
    grants, and its status from real activity.
    """

    id:                     str
    display_name:           str
    implementation:         Optional[str]
    implementation_version: Optional[str]
    connection_type:        str
    protocol_version:       Optional[str]
    declared_capabilities:  Dict[str, Any]
    granted:                Grants
    status:                 AgentStatus
    token_id:               int
    token_name:             str
    token_prefix:           str
    token_expires_at:       Instant
    first_seen_at:          Instant
    last_seen_at:           Instant
    last_ip:                Optional[str]
    open_streams:           int
    provider:               Optional[ProviderBrief] = None


class AgentRename(BaseModel):
    """
    A new display name.
    """

    model_config = ConfigDict(extra='forbid')

    display_name: str = Field(min_length=1, max_length=120)


class AuditRead(BaseModel):
    """
    One audited operation: who, where, what, outcome. Never arguments or
    content.
    """

    id:          int
    at:          Instant
    actor:       str
    agent_id:    Optional[str]
    agent_name:  Optional[str]
    token_id:    Optional[int]
    transport:   str
    operation:   str
    resource:    Optional[str]
    action:      Optional[str]
    outcome:     Outcome
    error_code:  Optional[str]
    object_refs: Optional[Dict[str, Any]]


class AuditPage(BaseModel):
    """
    A page of audit rows, newest first; `next_before` continues it.
    """

    items:       List[AuditRead]
    next_before: Optional[int]


class PresetRead(BaseModel):
    """
    A grant preset.
    """

    key:         str
    label:       str
    description: str
    grants:      Grants


class PermissionModel(BaseModel):
    """
    The grantable actions per resource, the presets and the hard rules no
    grant overrides.
    """

    applicable:     Grants
    presets:        List[PresetRead]
    default_preset: str
    hard_rules:     List[str]


class ConnectionsStatus(BaseModel):
    """
    The state of agent access shown on the Overview.
    """

    auth_mode:         Literal['token', 'dev']
    dev_mode:          bool
    mcp_paths:         List[str]
    tokens_active:     int
    tokens_total:      int
    agents_total:      int
    agents_online:     int
    open_streams:      int
    audit_last_24h:    int
    approvals_pending: int = 0
