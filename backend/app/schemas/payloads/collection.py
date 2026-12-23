"""
Payload collection schemas.
"""

from typing import List, Literal, Optional

from pydantic import BaseModel

from app.models import CollectionOrigin, PayloadActor
from app.schemas.common import Schema, UTCDateTime
from app.schemas.payloads.fields import Category, CollectionName, Description, Tags


DuplicateTarget = Literal['same', 'vault', 'global']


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

    `target` chooses the owner of the copy: the same owner as the original,
    the vault of the route (to adapt a global list for one program), or
    the global library (an explicit copy out of the vault).
    """

    name:   Optional[CollectionName] = None
    target: DuplicateTarget = 'same'


class CollectionRead(BaseModel):
    """
    Collection as returned by the API.
    """

    id:          int
    uid:         str
    vault_id:    Optional[int] = None
    scope:       Literal['global', 'vault']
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
