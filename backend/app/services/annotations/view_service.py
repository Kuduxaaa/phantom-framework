"""
Saved view use cases: list, create, change and delete views, and resolve
a history view into the criteria the history query evaluates.
"""

from typing import Any, Dict, List, Optional

from app.core.annotations.limits import MAX_VIEWS_PER_MODULE
from app.core.exceptions import ConflictError, InvalidValueError, NotFoundError
from app.models import SavedView, ViewModule
from app.repositories import FlowMatch
from app.schemas.annotations import ViewCreate, ViewRead, ViewUpdate, parse_view_query
from app.services.annotations.access import VIEW_EVENT, AnnotationAccess
from app.services.annotations.serialize import history_criteria, view_read


class SavedViewService(AnnotationAccess):
    """
    Manage a workspace's saved views.
    """

    async def list(self, module: Optional[ViewModule] = None) -> List[ViewRead]:
        """
        A workspace's views, pinned first, then by name.

        Args:
            module: Only views of this module.

        Returns:
            Views.
        """

        await self.workspace()

        return [view_read(view) for view in await self.views.list_all(module)]

    async def create(self, payload: ViewCreate) -> ViewRead:
        """
        Save a view.

        Args:
            payload: Module, name, query, layout and pin.

        Returns:
            The new view.

        Raises:
            InvalidValueError: Invalid query, foreign tag, or the module
                already holds `MAX_VIEWS_PER_MODULE` views.
            ConflictError: The name is taken in this module.
        """

        await self.workspace()

        if await self.views.count_for_module(payload.module) >= MAX_VIEWS_PER_MODULE:
            raise InvalidValueError(
                f'A workspace holds at most {MAX_VIEWS_PER_MODULE} saved views per module',
                details = {'limit': MAX_VIEWS_PER_MODULE},
            )

        await self._check_name(payload.module, payload.name)

        view = await self.views.create({
            'module':   payload.module,
            'name':     payload.name,
            'query':    await self._query(payload.module, payload.query),
            'columns':  payload.columns,
            'pinned':   payload.pinned,
        })

        await self.commit()

        result = view_read(view)
        await self.announce_all('created', [result])

        return result

    async def update(self, view_id: int, payload: ViewUpdate) -> ViewRead:
        """
        Rename, re-query, re-layout or (un)pin a view.

        Args:
            view_id: View primary key.
            payload: Fields to change.

        Returns:
            The updated view.
        """

        await self.workspace()

        view = await self.view(view_id)
        sent = payload.model_fields_set
        changes: Dict[str, Any] = {}

        if payload.name is not None:
            await self._check_name(view.module, payload.name, exclude_id=view.id)
            changes['name'] = payload.name

        if payload.query is not None:
            changes['query'] = await self._query(view.module, payload.query)

        if 'columns' in sent:
            changes['columns'] = payload.columns

        if payload.pinned is not None:
            changes['pinned'] = payload.pinned

        await self.views.update(view, changes)
        await self.commit()

        result = view_read(view)
        await self.announce_all('updated', [result])

        return result

    async def delete(self, view_id: int) -> None:
        """
        Delete a view.

        Args:
            view_id: View primary key.
        """

        await self.workspace()

        view = await self.view(view_id)
        result = view_read(view)

        await self.views.delete(view)
        await self.commit()

        await self.announce_all('deleted', [result])

    async def view(self, view_id: int) -> SavedView:
        """
        Fetch a view of a workspace.

        Raises:
            NotFoundError: The view does not exist in this workspace.
        """

        view = await self.views.get(view_id)

        if view is None:
            raise NotFoundError('Saved view', view_id)

        return view

    async def history_match(self, view_id: int) -> FlowMatch:
        """
        The criteria of a history view, for the server-side history query.

        Args:
            view_id: View primary key.

        Returns:
            Flow criteria.

        Raises:
            NotFoundError: The view does not exist in this workspace or is not
                a history view.
        """

        view = await self.view(view_id)

        if view.module != ViewModule.HISTORY:
            raise NotFoundError('History view', view_id)

        return history_criteria(parse_view_query(ViewModule.HISTORY, view.query))

    async def drop_tag(self, tag_id: int) -> List[ViewRead]:
        """
        Remove a deleted tag from every view query of a workspace, in the
        caller's transaction.

        Args:
            tag_id: The deleted tag.

        Returns:
            The views that changed.
        """

        changed: List[ViewRead] = []

        for view in await self.views.list_all():
            tag_ids = list((view.query or {}).get('tag_ids') or [])

            if tag_id in tag_ids:
                query = {**view.query, 'tag_ids': [value for value in tag_ids if value != tag_id]}
                changed.append(view_read(await self.views.update(view, {'query': query})))

        return changed

    async def announce_all(self, action: str, views: List[ViewRead]) -> None:
        """
        Announce changes to views.

        Args:
            action: `created`, `updated` or `deleted`.
            views: The views after the change (before, for a deletion).
        """

        for view in views:
            await self.announce(VIEW_EVENT, {'action': action, 'view': view.model_dump(mode='json')})

    async def _query(self, module: ViewModule, raw: Dict[str, Any]) -> Dict[str, Any]:
        """
        Validate a query for its module; its tags must be the workspace's.

        Returns:
            The normalised query to store.
        """

        query = parse_view_query(module, raw)
        tag_ids = getattr(query, 'tag_ids', [])

        if tag_ids:
            await self.workspace_tags(tag_ids, 'query.tag_ids')

        return query.model_dump(mode='json')

    async def _check_name(self, module: ViewModule, name: str, exclude_id: Optional[int] = None) -> None:
        """
        Refuse a name the module's views already use (case-insensitive).
        """

        if await self.views.name_taken(module, name, exclude_id):
            raise ConflictError(f'A {module.value} view named "{name}" already exists', details={'field': 'name'})
