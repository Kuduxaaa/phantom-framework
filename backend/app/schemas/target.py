"""
Target schemas.
"""

from typing import Annotated, List, Optional

from pydantic import Field, StringConstraints

from app.models import TargetStatus, TargetType
from app.schemas.common import LongText, ReadSchema, Schema, UTCDateTime


Identifier = Annotated[str, StringConstraints(min_length=1, max_length=512)]


class TargetCreate(Schema):
    """
    Payload for adding a target to a workspace.
    """

    identifier:  Identifier
    target_type: TargetType = TargetType.WEB
    description: Optional[LongText] = None


class TargetUpdate(Schema):
    """
    Payload for updating a target; omitted fields are left unchanged.
    """

    target_type: Optional[TargetType] = None
    status:      Optional[TargetStatus] = None
    description: Optional[LongText] = None
    tech_stack:  Optional[List[Annotated[str, StringConstraints(max_length=100)]]] = Field(default=None, max_length=100)


class TargetRead(ReadSchema):
    """
    Target as returned by the API.
    """

    id:              int
    identifier:      str
    target_type:     TargetType
    status:          TargetStatus
    is_wildcard:     bool = False
    ip_address:      Optional[str] = None
    tech_stack:      Optional[List[str]] = None
    risk_score:      int = 0
    description:     Optional[str] = None
    last_scanned_at: Optional[UTCDateTime] = None
    created_at:      Optional[UTCDateTime] = None
    findings_count:  int = 0
