"""
Lookups, checks, serialisation and events shared by the annotation
services.
"""

from typing import Dict, Iterable, List

from app.core.exceptions import InvalidValueError, NotFoundError
from app.core.redaction import in_agent_call
from app.models import AnnotationActor, AnnotationKind, Tag
from app.repositories import (
    AnnotationObjectRepository,
    AnnotationRepository,
    SavedViewRepository,
    TagRepository,
)
from app.schemas.annotations import AnnotationRead
from app.services.annotations.serialize import event_item
from app.services.base import BaseService
from app.services.workspace_service import WorkspaceService


TAG_EVENT = 'tag.updated'

ANNOTATION_EVENT = 'annotation.updated'

VIEW_EVENT = 'view.updated'

OBJECT_NAMES: Dict[AnnotationKind, str] = {
    AnnotationKind.FLOW:    'Flow',
    AnnotationKind.TARGET:  'Target',
    AnnotationKind.FINDING: 'Finding',
    AnnotationKind.ASSET:   'Asset',
}


def current_actor() -> AnnotationActor:
    """
    Who is making the change: an agent inside an MCP call, else the user.
    """

    return AnnotationActor.AGENT if in_agent_call() else AnnotationActor.USER


class AnnotationAccess(BaseService):
    """
    Shared lookups and events of the annotation services.
    """

    @property
    def tags(self) -> TagRepository:
        """
        Tag repository bound to this unit of work.
        """

        return TagRepository(self.session)

    @property
    def annotations(self) -> AnnotationRepository:
        """
        Annotation repository bound to this unit of work.
        """

        return AnnotationRepository(self.session)

    @property
    def views(self) -> SavedViewRepository:
        """
        Saved view repository bound to this unit of work.
        """

        return SavedViewRepository(self.session)

    @property
    def objects(self) -> AnnotationObjectRepository:
        """
        Existence checks of annotated objects.
        """

        return AnnotationObjectRepository(self.session)

    async def workspace(self) -> None:
        """
        Require the workspace of the route or tool call.

        Raises:
            NotFoundError: The workspace does not exist.
        """

        await WorkspaceService(self.session, self.bus).get()

    async def tag(self, tag_id: int) -> Tag:
        """
        Fetch a tag of a workspace.

        Raises:
            NotFoundError: The tag does not exist in this workspace.
        """

        tag = await self.tags.get(tag_id)

        if tag is None:
            raise NotFoundError('Tag', tag_id)

        return tag

    async def require_object(self, kind: AnnotationKind, object_id: int) -> None:
        """
        Require one object of a workspace.

        Raises:
            NotFoundError: The object does not exist in this workspace.
        """

        if object_id not in await self.objects.existing(kind, [object_id]):
            raise NotFoundError(OBJECT_NAMES[kind], object_id)

    async def require_objects(self, kind: AnnotationKind, ids: List[int]) -> None:
        """
        Require every object of a batch.

        Raises:
            InvalidValueError: Some ids are not objects of this workspace.
        """

        found = await self.objects.existing(kind, ids)
        missing = [object_id for object_id in ids if object_id not in found]

        if missing:
            raise InvalidValueError(
                f'{len(missing)} of the {kind.value} ids do not exist in this workspace',
                details = {'field': 'ids', 'missing': missing[:20]},
            )

    async def workspace_tags(self, tag_ids: Iterable[int], field: str = 'tag_ids') -> List[Tag]:
        """
        Resolve tag ids that must all belong to the workspace.

        Args:
            tag_ids: Requested tag ids, in order.
            field: Request field named in the error.

        Returns:
            The tags, in request order.

        Raises:
            InvalidValueError: A tag does not exist in this workspace.
        """

        requested = list(dict.fromkeys(tag_ids))
        found = {tag.id: tag for tag in await self.tags.of_workspace(requested)}
        missing = [tag_id for tag_id in requested if tag_id not in found]

        if missing:
            raise InvalidValueError('Unknown tags for this workspace', details={'field': field, 'tag_ids': missing})

        return [found[tag_id] for tag_id in requested]

    async def annotations_changed(self, kind: AnnotationKind, reads: List[AnnotationRead]) -> None:
        """
        Announce new annotation states of some objects.

        Args:
            kind: Object kind.
            reads: Annotations after the change (empty ones included).
        """

        if not reads:
            return

        data = {
            'kind':        kind.value,
            'ids':         [read.object_id for read in reads],
            'annotations': [event_item(read) for read in reads],
        }

        await self.announce(ANNOTATION_EVENT, data)
