"""
Batch annotation changes for multi-select: bookmark, add tags and remove
tags on up to `MAX_BATCH_IDS` objects of one kind, all or nothing.
"""

from datetime import datetime, timezone
from typing import Dict, List, Optional, Tuple

from app.core.annotations.limits import MAX_TAGS_PER_ANNOTATION
from app.core.exceptions import InvalidValueError
from app.models import Annotation, AnnotationKind, Tag
from app.schemas.annotations import AnnotationBatch, AnnotationBatchResult, AnnotationRead
from app.services.annotations.access import AnnotationAccess, current_actor
from app.services.annotations.serialize import annotation_read, empty_read


State = Tuple[bool, Tuple[int, ...]]


def state_of(annotation: Optional[Annotation]) -> State:
    """
    The bookmark and tags of an annotation, for change detection.
    """

    if annotation is None:
        return False, ()

    return bool(annotation.bookmarked), tuple(annotation.tag_ids)


class AnnotationBatchService(AnnotationAccess):
    """
    Change many annotations in one transaction.
    """

    async def apply(self, payload: AnnotationBatch) -> AnnotationBatchResult:
        """
        Apply one batch.

        Every id must be an object of the workspace and every tag a tag of the
        workspace; otherwise nothing changes. Objects that end up with nothing
        lose their annotation.

        Args:
            payload: Kind, ids and changes.

        Returns:
            The number of changed objects and the state of every object.

        Raises:
            InvalidValueError: Unknown objects or tags, or an object would
                carry more than `MAX_TAGS_PER_ANNOTATION` tags.
        """

        await self.workspace()
        await self.require_objects(payload.kind, payload.ids)

        adding = await self.workspace_tags(payload.add_tag_ids, 'add_tag_ids')
        await self.workspace_tags(payload.remove_tag_ids, 'remove_tag_ids')

        current = {item.object_id: item for item in await self.annotations.for_objects(payload.kind, payload.ids)}
        changed: List[int] = []
        emptied: List[int] = []

        for object_id in payload.ids:
            annotation = current.get(object_id)
            before = state_of(annotation)
            annotation = annotation or self._new(payload.kind, object_id)

            self._change(annotation, payload, adding)

            if state_of(annotation) == before:
                if annotation.id is None:
                    self.session.expunge(annotation)

                continue

            changed.append(object_id)
            annotation.actor = current_actor()
            annotation.updated_at = datetime.now(timezone.utc)

            if annotation.empty and annotation.id is not None:
                emptied.append(annotation.id)

        await self.session.flush()
        await self.annotations.delete_ids(emptied)
        await self.commit()

        reads = await self._reads(payload.kind, payload.ids)
        await self.annotations_changed(payload.kind, [reads[object_id] for object_id in changed])

        return AnnotationBatchResult(
            kind        = payload.kind,
            affected    = len(changed),
            annotations = [reads[object_id] for object_id in payload.ids],
        )

    def _new(self, kind: AnnotationKind, object_id: int) -> Annotation:
        """
        A new annotation, staged in the session.
        """

        annotation = Annotation(object_kind=kind, object_id=object_id, bookmarked=False, tags=[])
        self.session.add(annotation)

        return annotation

    @staticmethod
    def _change(annotation: Annotation, payload: AnnotationBatch, adding: List[Tag]) -> None:
        """
        Apply the batch's changes to one annotation.

        Raises:
            InvalidValueError: The object would carry too many tags.
        """

        if payload.bookmarked is not None:
            annotation.bookmarked = payload.bookmarked

        removing = set(payload.remove_tag_ids)
        kept = [tag for tag in annotation.tags if tag.id not in removing]
        present = {tag.id for tag in kept}
        tags = kept + [tag for tag in adding if tag.id not in present]

        if len(tags) > MAX_TAGS_PER_ANNOTATION:
            raise InvalidValueError(
                f'An object carries at most {MAX_TAGS_PER_ANNOTATION} tags',
                details = {'object_id': annotation.object_id, 'limit': MAX_TAGS_PER_ANNOTATION},
            )

        if [tag.id for tag in tags] != annotation.tag_ids:
            annotation.tags = tags

    async def _reads(self, kind: AnnotationKind, ids: List[int]) -> Dict[int, AnnotationRead]:
        """
        The state of every object of the batch, read after the commit.
        """

        found = {item.object_id: annotation_read(item) for item in await self.annotations.for_objects(kind, ids)}

        return {object_id: found.get(object_id) or empty_read(kind, object_id) for object_id in ids}
