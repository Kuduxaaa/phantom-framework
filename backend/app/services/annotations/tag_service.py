"""
Tag use cases: list, create, rename or recolour, and delete.
"""

from typing import Dict, List, Optional

from app.core.annotations.limits import MAX_TAGS_PER_WORKSPACE
from app.core.exceptions import ConflictError, InvalidValueError
from app.schemas.annotations import TagCreate, TagRead, TagUpdate
from app.services.annotations.access import TAG_EVENT, AnnotationAccess
from app.services.annotations.serialize import tag_read
from app.services.annotations.view_service import SavedViewService


class TagService(AnnotationAccess):
    """
    Manage a workspace's tags.
    """

    async def list(self) -> List[TagRead]:
        """
        A workspace's tags by name, with how many objects carry each.

        Returns:
            Tags.
        """

        await self.workspace()

        tags = await self.tags.list_all()
        usage = await self.tags.usage(tag.id for tag in tags)

        return [tag_read(tag, usage.get(tag.id, 0)) for tag in tags]

    async def create(self, payload: TagCreate) -> TagRead:
        """
        Create a tag.

        Args:
            payload: Name and colour.

        Returns:
            The new tag.

        Raises:
            InvalidValueError: The workspace holds `MAX_TAGS_PER_WORKSPACE` tags.
            ConflictError: The name is taken (case-insensitive).
        """

        await self.workspace()

        if await self.tags.count_all() >= MAX_TAGS_PER_WORKSPACE:
            raise InvalidValueError(f'A workspace holds at most {MAX_TAGS_PER_WORKSPACE} tags', details={'limit': MAX_TAGS_PER_WORKSPACE})

        await self._check_name(payload.name)

        tag = await self.tags.create({'name': payload.name, 'color': payload.color})
        await self.commit()

        result = tag_read(tag)
        await self._changed('created', result)

        return result

    async def update(self, tag_id: int, payload: TagUpdate) -> TagRead:
        """
        Rename or recolour a tag.

        Args:
            tag_id: Tag primary key.
            payload: Fields to change.

        Returns:
            The updated tag.
        """

        await self.workspace()

        tag = await self.tag(tag_id)
        changes = {key: value for key, value in payload.model_dump(exclude_unset=True).items() if value is not None}

        if 'name' in changes:
            await self._check_name(changes['name'], exclude_id=tag.id)

        await self.tags.update(tag, changes)
        await self.commit()

        usage = await self.tags.usage([tag.id])
        result = tag_read(tag, usage.get(tag.id, 0))
        await self._changed('updated', result)

        return result

    async def delete(self, tag_id: int) -> None:
        """
        Delete a tag: it leaves every annotation (an annotation left with
        nothing is deleted) and every saved view query, in one
        transaction.

        Args:
            tag_id: Tag primary key.
        """

        await self.workspace()

        tag = await self.tag(tag_id)
        result = tag_read(tag)
        carriers = await self.annotations.ids_with_tag(tag.id)
        views = SavedViewService(self.session, self.bus)

        await self.tags.delete(tag)
        await self.annotations.delete_empty(carriers)
        changed_views = await views.drop_tag(tag_id)
        await self.commit()

        await self._changed('deleted', result, annotations=len(carriers))
        await views.announce_all('updated', changed_views)

    async def _check_name(self, name: str, exclude_id: Optional[int] = None) -> None:
        """
        Refuse a name the workspace already uses (case-insensitive).
        """

        if await self.tags.name_taken(name, exclude_id):
            raise ConflictError(f'A tag named "{name}" already exists in this workspace', details={'field': 'name'})

    async def _changed(self, action: str, tag: TagRead, **extra: int) -> None:
        """
        Announce a change to a tag.

        Args:
            action: `created`, `updated` or `deleted`.
            tag: The tag after the change (before, for a deletion).
            **extra: Additional event fields.
        """

        data: Dict[str, object] = {'action': action, 'tag': tag.model_dump(mode='json'), **extra}

        await self.announce(TAG_EVENT, data)
