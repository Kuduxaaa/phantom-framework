"""
Request collections (`docs/guides/collections.md`).
"""

from typing import Annotated, List, Optional

from pydantic import Field, StringConstraints

from app.schemas.common import ReadSchema, Schema, UTCDateTime
from app.schemas.repeater.fields import DraftText, NoteText, Port, Scheme, TabName, TabSettings, TargetHost


CollectionName = Annotated[str, StringConstraints(min_length=1, max_length=120, strip_whitespace=True)]

EXPORT_FORMAT = 'phantom.collection/1'


class CollectionCreate(Schema):
    name:        CollectionName
    description: Optional[str] = Field(default=None, max_length=500)


class CollectionUpdate(Schema):
    name:        Optional[CollectionName] = None
    description: Optional[str] = Field(default=None, max_length=500)


class ItemInput(Schema):
    """
    A request definition: the raw request, where it goes, how it is sent.
    """

    name:     TabName
    raw:      DraftText = ''
    scheme:   Scheme = 'https'
    host:     Optional[TargetHost] = None
    port:     Optional[Port] = None
    settings: TabSettings = Field(default_factory=TabSettings)
    note:     Optional[NoteText] = None


class ItemUpdate(Schema):
    name:     Optional[TabName] = None
    raw:      Optional[DraftText] = None
    scheme:   Optional[Scheme] = None
    host:     Optional[TargetHost] = None
    port:     Optional[Port] = None
    settings: Optional[TabSettings] = None
    note:     Optional[NoteText] = None
    position: Optional[int] = Field(default=None, ge=0)


class CollectionItemRead(ReadSchema):
    id:            int
    collection_id: int
    position:      int
    name:          str
    raw:           str
    scheme:        Scheme
    host:          Optional[str] = None
    port:          Optional[int] = None
    settings:      TabSettings
    note:          Optional[str] = None
    actor:         str
    created_at:    UTCDateTime
    updated_at:    Optional[UTCDateTime] = None


class RequestCollectionRead(ReadSchema):
    id:          int
    name:        str
    description: Optional[str] = None
    item_count:  int
    created_at:  UTCDateTime
    updated_at:  Optional[UTCDateTime] = None


class CollectionDetail(RequestCollectionRead):
    items: List[CollectionItemRead]


class CollectionExport(Schema):
    """
    A collection as JSON, without ids, to import elsewhere.
    """

    format:      str = EXPORT_FORMAT
    name:        CollectionName
    description: Optional[str] = Field(default=None, max_length=500)
    items:       List[ItemInput] = Field(default_factory=list, max_length=500)


class OpenApiImportResult(Schema):
    """
    What an OpenAPI or Swagger import would create, or created.

    Attributes:
        dry_run: Whether this was a dry run; `collection` is absent then.
        operations: Operations read from the description.
        preview: The first request names, in document order.
        collection: The collection created, with its requests.
    """

    dry_run:    bool
    operations: int
    preview:    List[str] = Field(default_factory=list)
    collection: Optional[CollectionDetail] = None


class PostmanImportResult(Schema):
    """
    What a Postman collection import would create, or created.

    Attributes:
        dry_run: Whether this was a dry run; `collection` is absent then.
        requests: Request items read from the collection, folders included.
        preview: The first request names, folder path included.
        collection: The collection created, with its requests.
    """

    dry_run:    bool
    requests:   int
    preview:    List[str] = Field(default_factory=list)
    collection: Optional[CollectionDetail] = None


class GraphQlImportResult(Schema):
    """
    What a GraphQL introspection import would create, or created.

    Attributes:
        dry_run: Whether this was a dry run; `collection` is absent then.
        operations: Query and mutation root fields read, with a usable
            selection; one whose return type needs more than this can
            build is left out.
        preview: The first request names, in schema order.
        collection: The collection created, with its requests.
    """

    dry_run:    bool
    operations: int
    preview:    List[str] = Field(default_factory=list)
    collection: Optional[CollectionDetail] = None
