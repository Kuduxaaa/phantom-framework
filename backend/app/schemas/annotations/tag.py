"""
Tag schemas.
"""

from typing import Optional

from pydantic import BaseModel

from app.models import TagColor
from app.schemas.annotations.fields import TagName
from app.schemas.common import Schema, UTCDateTime


class TagCreate(Schema):
    """
    Payload for creating a tag.
    """

    name:  TagName
    color: TagColor = TagColor.GRAY


class TagUpdate(Schema):
    """
    Payload for renaming or recolouring a tag; omitted fields are
    unchanged.
    """

    name:  Optional[TagName] = None
    color: Optional[TagColor] = None


class TagRead(BaseModel):
    """
    Tag as returned by the API.

    Attributes:
        count: Number of objects carrying the tag.
    """

    id:         int
    name:       str
    color:      TagColor
    count:      int = 0
    created_at: Optional[UTCDateTime] = None
    updated_at: Optional[UTCDateTime] = None
