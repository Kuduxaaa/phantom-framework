"""
API representations of tags, annotations and saved views, the event form
of an annotation, and the flow criteria of a history view.
"""

from typing import Any, Dict

from app.models import Annotation, AnnotationKind, SavedView, Tag
from app.repositories import FlowMatch
from app.schemas.annotations import AnnotationRead, HistoryQuery, TagRead, ViewRead


def tag_read(tag: Tag, count: int = 0) -> TagRead:
    """
    API representation of a tag.

    Args:
        tag: Tag entity.
        count: Objects carrying the tag.

    Returns:
        TagRead.
    """

    return TagRead(
        id         = tag.id,
        name       = tag.name,
        color      = tag.color,
        count      = count,
        created_at = tag.created_at,
        updated_at = tag.updated_at,
    )


def annotation_read(annotation: Annotation) -> AnnotationRead:
    """
    API representation of an annotation.

    Args:
        annotation: Annotation with its tags loaded.

    Returns:
        AnnotationRead.
    """

    return AnnotationRead(
        id          = annotation.id,
        object_kind = annotation.object_kind,
        object_id   = annotation.object_id,
        bookmarked  = bool(annotation.bookmarked),
        note        = annotation.note,
        tag_ids     = annotation.tag_ids,
        actor       = annotation.actor,
        created_at  = annotation.created_at,
        updated_at  = annotation.updated_at,
    )


def empty_read(kind: AnnotationKind, object_id: int) -> AnnotationRead:
    """
    How an object without an annotation reads.
    """

    return AnnotationRead(object_kind=kind, object_id=object_id)


def event_item(read: AnnotationRead) -> Dict[str, Any]:
    """
    One object's state in an `annotation.updated` event.

    The note text is left out on purpose: events reach every listener of
    the bus, and a note may hold text the user pasted. `has_note` tells
    the interface to read the note when it shows it.

    Args:
        read: The object's annotation after the change.

    Returns:
        JSON-compatible state.
    """

    return {
        'object_id':  read.object_id,
        'bookmarked': read.bookmarked,
        'tag_ids':    list(read.tag_ids),
        'has_note':   bool(read.note),
        'actor':      read.actor.value if read.actor else None,
        'updated_at': read.updated_at.isoformat() if read.updated_at else None,
    }


def view_read(view: SavedView) -> ViewRead:
    """
    API representation of a saved view.
    """

    return ViewRead(
        id         = view.id,
        module     = view.module,
        name       = view.name,
        query      = dict(view.query or {}),
        columns    = view.columns,
        pinned     = bool(view.pinned),
        created_at = view.created_at,
        updated_at = view.updated_at,
    )


def history_criteria(query: HistoryQuery) -> FlowMatch:
    """
    The flow criteria of a history view's query.
    """

    return FlowMatch(
        in_scope       = query.in_scope,
        hosts          = query.hosts,
        methods        = query.methods,
        status_classes = query.status_classes,
        search         = query.search,
        tag_ids        = query.tag_ids,
        bookmarked     = query.bookmarked,
    )
