"""
Payload collection schemas.
"""

from typing import List, Optional

from pydantic import BaseModel

from app.models import CollectionOrigin, PayloadActor
from app.schemas.common import Schema, UTCDateTime
from app.schemas.payloads.fields import Category, CollectionName, Description, Tags



class CollectionCreate(Schema):
    """
    Payload for creating an empty collection.
    """

    name:        CollectionName
    description: Optional[Description] = None
    category:    Optional[Category] = None
    tags:        Tags = []


class CollectionUpdate(Schema):
    """
    Payload for renaming or describing a collection; omitted fields are
    unchanged, and `tags` replaces the list as a whole.
    """

    name:        Optional[CollectionName] = None
    description: Optional[Description] = None
    category:    Optional[Category] = None
    tags:        Optional[Tags] = None


class CollectionDuplicate(Schema):
    """
    Payload for duplicating a collection with all of its items.
    """

    name:   Optional[CollectionName] = None


class CollectionRead(BaseModel):
    """
    Collection as returned by the API.
    """

    id:          int
    uid:         str
    name:        str
    description: Optional[str] = None
    category:    Optional[str] = None
    tags:        List[str] = []
    origin:      CollectionOrigin
    source_ref:  Optional[str] = None
    actor:       PayloadActor
    builtin:     bool = False
    read_only:   bool = False
    item_count:  int
    total_bytes: int
    archived:    bool
    archived_at: Optional[UTCDateTime] = None
    created_at:  Optional[UTCDateTime] = None
    updated_at:  Optional[UTCDateTime] = None


class CategoryList(BaseModel):
    """
    Suggested categories and the ones in use.
    """

    suggested: List[str]
    in_use:    List[str]
