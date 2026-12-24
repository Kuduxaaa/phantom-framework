"""
Annotation schemas: one object's annotation, batch changes and reads.
"""

from typing import List, Optional

from pydantic import BaseModel, model_validator

from app.models import AnnotationActor, AnnotationKind
from app.schemas.annotations.fields import BatchIds, Note, TagIds
from app.schemas.common import Schema, UTCDateTime


class AnnotationUpsert(Schema):
    """
    Payload for setting an object's annotation.

    Omitted fields are unchanged. `note: null` or `""` removes the note,
    and `tag_ids` replaces the tag list as a whole. When nothing is left
    (no bookmark, note or tag) the annotation is deleted.
    """

    bookmarked: Optional[bool] = None
    note:       Note = None
    tag_ids:    Optional[TagIds] = None


class AnnotationBatch(Schema):
    """
    Payload for changing the annotations of many objects of one kind at
    once (multi-select). Notes are not changed in batch.

    Attributes:
        kind: Object kind.
        ids: Object ids, all in the route's workspace.
        bookmarked: Set (True) or clear (False) the bookmark.
        add_tag_ids: Tags to add.
        remove_tag_ids: Tags to remove.
    """

    kind:           AnnotationKind
    ids:            BatchIds
    bookmarked:     Optional[bool] = None
    add_tag_ids:    TagIds = []
    remove_tag_ids: TagIds = []

    @model_validator(mode='after')
    def _has_change(self) -> 'AnnotationBatch':
        """
        Refuse a batch that changes nothing or adds and removes one tag.
        """

        if self.bookmarked is None and not self.add_tag_ids and not self.remove_tag_ids:
            raise ValueError('Set bookmarked, add_tag_ids or remove_tag_ids')

        if set(self.add_tag_ids) & set(self.remove_tag_ids):
            raise ValueError('A tag cannot be added and removed in the same batch')

        return self


class AnnotationRead(BaseModel):
    """
    An object's annotation as returned by the API.

    An object without an annotation reads as `id: null`, not bookmarked,
    no note and no tags.
    """

    id:          Optional[int] = None
    object_kind: AnnotationKind
    object_id:   int
    bookmarked:  bool = False
    note:        Optional[str] = None
    tag_ids:     List[int] = []
    actor:       Optional[AnnotationActor] = None
    created_at:  Optional[UTCDateTime] = None
    updated_at:  Optional[UTCDateTime] = None


class AnnotationBatchResult(BaseModel):
    """
    Outcome of a batch change.

    Attributes:
        kind: Object kind.
        affected: Objects whose annotation changed.
        annotations: The state of every object of the batch, in request
            order.
    """

    kind:        AnnotationKind
    affected:    int
    annotations: List[AnnotationRead]
