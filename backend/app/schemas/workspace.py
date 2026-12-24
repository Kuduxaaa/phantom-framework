"""
Workspace schemas.
"""

from typing import Annotated, Dict, List, Optional

from pydantic import AfterValidator, Field, HttpUrl, StringConstraints, field_validator

from app.core.scope_patterns import normalize_scope_pattern
from app.models import PlatformType
from app.schemas.common import HostPattern, Name, ReadSchema, Schema, UTCDateTime


ScopePattern = Annotated[str, StringConstraints(min_length=1, max_length=255), AfterValidator(normalize_scope_pattern)]


class ScopeRules(Schema):
    """
    In/out scope patterns of a workspace.

    Each pattern is an exact host, a `*.` suffix, an IP literal or a CIDR
    range (`app.core.scope_patterns`); patterns are stored in canonical
    form, without duplicates.
    """

    include: List[ScopePattern] = Field(default_factory=list, alias='in', max_length=500)
    exclude: List[ScopePattern] = Field(default_factory=list, alias='out', max_length=500)

    @field_validator('include', 'exclude')
    @classmethod
    def _unique(cls, value: List[str]) -> List[str]:
        """
        Drop duplicates of canonical patterns, keeping the first.

        Args:
            value: Canonical patterns (each validated on its own, so an
                error points at its index).

        Returns:
            Patterns in their original order without duplicates.
        """

        return list(dict.fromkeys(value))

    def to_rules(self) -> Dict[str, List[str]]:
        """
        Convert to the JSON shape stored on the workspace.

        Returns:
            Dictionary with "in" and "out" lists.
        """

        return {'in': list(self.include), 'out': list(self.exclude)}


class WorkspaceUpdate(Schema):
    """
    Payload for updating a workspace; omitted fields are left unchanged.
    """

    name:          Optional[Name] = None
    platform:      Optional[PlatformType] = None
    target_domain: Optional[HostPattern] = None
    program_url:   Optional[HttpUrl] = None
    scope_rules:   Optional[ScopeRules] = None
    scope_enabled: Optional[bool] = Field(default=None, description='Turn the scope on or off; off, every host is allowed and the rules are kept.')


class WorkspaceStats(ReadSchema):
    """
    Aggregated counters.
    """

    targets:       int
    findings:      int
    by_severity:   Dict[str, int]
    active_scans:  int
    last_activity: Optional[UTCDateTime] = None


class WorkspaceRead(ReadSchema):
    """
    Workspace as returned by the API.
    """

    name:          str
    platform:      PlatformType
    target_domain: str
    program_url:   Optional[str] = None
    scope_rules:   Dict[str, List[str]]
    scope_enabled: bool = False
    created_at:    Optional[UTCDateTime] = None
    updated_at:    Optional[UTCDateTime] = None
    stats:         Optional[WorkspaceStats] = None


class DataPolicy(Schema):
    """
    The data policy: keep its HTTP history `flow_days` days
    (annotated flows and finding evidence always stay; None follows the
    global retention), and overwrite its stored file contents before
    removing them (`secure_delete`).
    """

    flow_days:     Optional[int] = Field(default=None, ge=1, le=3650)
    secure_delete: bool = False
