"""
Annotation endpoints: batch read, one object's annotation, and batch
changes for multi-select.
"""

from typing import Annotated, List, Optional

from fastapi import APIRouter, Query

from app.api.deps import Annotations
from app.core.annotations.limits import MAX_BATCH_IDS, MAX_QUERY_TAGS
from app.models import AnnotationKind
from app.repositories import AnnotationFilter
from app.schemas.annotations import AnnotationBatch, AnnotationBatchResult, AnnotationRead, AnnotationUpsert


router = APIRouter(tags=['annotations'])


@router.get('/annotations', response_model=List[AnnotationRead])
async def list_annotations(
    annotations: Annotations,
    kind:        Optional[AnnotationKind] = None,
    ids:         Annotated[Optional[List[int]], Query(max_length=MAX_BATCH_IDS)] = None,
    tag:         Annotated[Optional[List[int]], Query(max_length=MAX_QUERY_TAGS)] = None,
    bookmarked:  Optional[bool] = None,
    before_id:   Optional[int] = None,
    limit:       int = Query(default=500, ge=1, le=MAX_BATCH_IDS),
) -> List[AnnotationRead]:
    """
    Existing annotations, newest first: of some objects (`kind` and
    repeated `ids`, for table rows), or every object carrying any of the
    `tag` ids or a bookmark, across kinds.
    """

    criteria = AnnotationFilter(
        kind       = kind,
        ids        = ids or [],
        tag_ids    = tag or [],
        bookmarked = bookmarked,
        before_id  = before_id,
        limit      = limit,
    )

    return await annotations.annotations.list(criteria)


@router.post('/annotations/batch', response_model=AnnotationBatchResult)
async def batch_annotations(payload: AnnotationBatch, annotations: Annotations) -> AnnotationBatchResult:
    """
    Bookmark, add tags to or remove tags from many objects of one kind,
    all or nothing.
    """

    return await annotations.batch.apply(payload)


@router.get('/annotations/{kind}/{object_id}', response_model=AnnotationRead)
async def get_annotation(kind: AnnotationKind, object_id: int, annotations: Annotations) -> AnnotationRead:
    """
    One object's annotation (the empty state when it has none).
    """

    return await annotations.annotations.get(kind, object_id)


@router.put('/annotations/{kind}/{object_id}', response_model=AnnotationRead)
async def set_annotation(
    kind:        AnnotationKind,
    object_id:   int,
    payload:     AnnotationUpsert,
    annotations: Annotations,
) -> AnnotationRead:
    """
    Set an object's bookmark, note and tags; omitted fields are unchanged
    and an annotation left with nothing is deleted.
    """

    return await annotations.annotations.set(kind, object_id, payload)
