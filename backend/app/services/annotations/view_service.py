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
    Manage a vault's saved views.
    """

    async def list(self, vault_id: int, module: Optional[ViewModule] = None) -> List[ViewRead]:
        """
        A vault's views, pinned first, then by name.

        Args:
            vault_id: Owning vault.
            module: Only views of this module.

        Returns:
            Views.
        """

        await self.vault(vault_id)

        return [view_read(view) for view in await self.views.list_for_vault(vault_id, module)]

    async def create(self, vault_id: int, payload: ViewCreate) -> ViewRead:
        """
        Save a view.

        Args:
            vault_id: Owning vault.
            payload: Module, name, query, layout and pin.

        Returns:
            The new view.

        Raises:
            InvalidValueError: Invalid query, foreign tag, or the module
                already holds `MAX_VIEWS_PER_MODULE` views.
            ConflictError: The name is taken in this module.
        """

        await self.vault(vault_id)

        if await self.views.count_for_module(vault_id, payload.module) >= MAX_VIEWS_PER_MODULE:
            raise InvalidValueError(
                f'A workspace holds at most {MAX_VIEWS_PER_MODULE} saved views per module',
                details = {'limit': MAX_VIEWS_PER_MODULE},
            )

        await self._check_name(vault_id, payload.module, payload.name)

        view = await self.views.create({
            'vault_id': vault_id,
            'module':   payload.module,
            'name':     payload.name,
            'query':    await self._query(vault_id, payload.module, payload.query),
            'columns':  payload.columns,
            'pinned':   payload.pinned,
        })

        await self.commit()

        result = view_read(view)
        await self.announce_all('created', [result])

        return result

    async def update(self, vault_id: int, view_id: int, payload: ViewUpdate) -> ViewRead:
        """
        Rename, re-query, re-layout or (un)pin a view.

        Args:
            vault_id: Owning vault.
            view_id: View primary key.
            payload: Fields to change.

        Returns:
            The updated view.
        """

        await self.vault(vault_id)

        view = await self.view(vault_id, view_id)
        sent = payload.model_fields_set
        changes: Dict[str, Any] = {}

        if payload.name is not None:
            await self._check_name(vault_id, view.module, payload.name, exclude_id=view.id)
            changes['name'] = payload.name

        if payload.query is not None:
            changes['query'] = await self._query(vault_id, view.module, payload.query)

        if 'columns' in sent:
            changes['columns'] = payload.columns

        if payload.pinned is not None:
            changes['pinned'] = payload.pinned

        await self.views.update(view, changes)
        await self.commit()

        result = view_read(view)
        await self.announce_all('updated', [result])

        return result

    async def delete(self, vault_id: int, view_id: int) -> None:
        """
        Delete a view.

        Args:
            vault_id: Owning vault.
            view_id: View primary key.
        """

        await self.vault(vault_id)

        view = await self.view(vault_id, view_id)
        result = view_read(view)

        await self.views.delete(view)
        await self.commit()

        await self.announce_all('deleted', [result])

    async def view(self, vault_id: int, view_id: int) -> SavedView:
        """
        Fetch a view of a vault.

        Raises:
            NotFoundError: The view does not exist in this vault.
        """

        view = await self.views.get(view_id)

        if view is None or view.vault_id != vault_id:
            raise NotFoundError('Saved view', view_id)

        return view

    async def history_match(self, vault_id: int, view_id: int) -> FlowMatch:
        """
        The criteria of a history view, for the server-side history query.

        Args:
            vault_id: Owning vault.
            view_id: View primary key.

        Returns:
            Flow criteria.

        Raises:
            NotFoundError: The view does not exist in this vault or is not
                a history view.
        """

        view = await self.view(vault_id, view_id)

        if view.module != ViewModule.HISTORY:
            raise NotFoundError('History view', view_id)

        return history_criteria(parse_view_query(ViewModule.HISTORY, view.query))

    async def drop_tag(self, vault_id: int, tag_id: int) -> List[ViewRead]:
        """
        Remove a deleted tag from every view query of a vault, in the
        caller's transaction.

        Args:
            vault_id: Owning vault.
            tag_id: The deleted tag.

        Returns:
            The views that changed.
        """

        changed: List[ViewRead] = []

        for view in await self.views.list_for_vault(vault_id):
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
            await self.announce(VIEW_EVENT, {'action': action, 'view': view.model_dump(mode='json')}, vault_id=view.vault_id)

    async def _query(self, vault_id: int, module: ViewModule, raw: Dict[str, Any]) -> Dict[str, Any]:
        """
        Validate a query for its module; its tags must be the vault's.

        Returns:
            The normalised query to store.
        """

        query = parse_view_query(module, raw)
        tag_ids = getattr(query, 'tag_ids', [])

        if tag_ids:
            await self.vault_tags(vault_id, tag_ids, 'query.tag_ids')

        return query.model_dump(mode='json')

    async def _check_name(self, vault_id: int, module: ViewModule, name: str, exclude_id: Optional[int] = None) -> None:
        """
        Refuse a name the module's views already use (case-insensitive).
        """

        if await self.views.name_taken(vault_id, module, name, exclude_id):
            raise ConflictError(f'A {module.value} view named "{name}" already exists', details={'field': 'name'})
