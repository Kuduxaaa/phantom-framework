"""
Shared lookups, cursors and events of the asset services.
"""

import base64
import json

from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

from sqlalchemy.ext.asyncio import AsyncSession

from app.core.assets.types import Actor
from app.core.events import EventBus
from app.core.exceptions import InvalidValueError, NotFoundError
from app.core.redaction import in_agent_call
from app.models import ResearchAsset, Workspace, current_workspace
from app.repositories import (
    AnnotationMarkRepository,
    AssetEventRepository,
    AssetObservationRepository,
    AssetRelationRepository,
    AssetRepository,
    AssetSourceRepository,
)
from app.services.base import BaseService


UPDATED_EVENT = 'asset.updated'

DELETED_EVENT = 'asset.deleted'

SYNCED_EVENT = 'assets.synced'

EVENT_IDS = 100
"""
Asset ids named in one `asset.updated` event; `count` always has the
full number.
"""


def current_actor() -> Actor:
    """
    Who is making the change: an agent inside an MCP call, else the user.
    """

    return Actor.AGENT if in_agent_call() else Actor.USER


def utc(value: Optional[datetime]) -> datetime:
    """
    A stored time as an aware UTC datetime (SQLite drops the zone); now
    when there is none.
    """

    if value is None:
        return datetime.now(timezone.utc)

    return value.replace(tzinfo=timezone.utc) if value.tzinfo is None else value.astimezone(timezone.utc)


def encode_cursor(value: Any, last_id: int) -> str:
    """
    An opaque cursor of a (sort value, id) pair.
    """

    if isinstance(value, datetime):
        value = {'t': utc(value).isoformat()}

    return base64.urlsafe_b64encode(json.dumps([value, last_id]).encode('utf-8')).decode('ascii')


def decode_cursor(cursor: Optional[str], kind: type = datetime) -> Optional[Tuple[Any, int]]:
    """
    The (sort value, id) pair of a cursor, or None.

    Args:
        cursor: Cursor of a previous page.
        kind: What the page is sorted by: a time, a text or a number.

    Raises:
        InvalidValueError: The cursor was not made by this API, or for
            another sort.
    """

    if not cursor:
        return None

    try:
        value, last_id = json.loads(base64.urlsafe_b64decode(cursor.encode('ascii')))

        if isinstance(value, dict):
            value = datetime.fromisoformat(value['t'])

        if not isinstance(value, kind):
            raise TypeError(f'{kind.__name__} expected')

        return value, int(last_id)

    except (ValueError, TypeError, KeyError, OverflowError) as error:
        raise InvalidValueError('Invalid cursor', details={'field': 'cursor'}) from error


class AssetAccess(BaseService):
    """
    Base of the asset services: repositories, ownership and events.

    Attributes:
        assets: Asset repository.
        observations: Observation repository.
        relations: Relation repository.
        events: History repository.
        sources: Source reads and sync state.
        marks: Annotation marks of assets.
        workspace: Workspace service.
    """

    def __init__(self, session: AsyncSession, bus: EventBus):
        super().__init__(session, bus)

        self.assets = AssetRepository(session)
        self.observations = AssetObservationRepository(session)
        self.relations = AssetRelationRepository(session)
        self.events = AssetEventRepository(session)
        self.sources = AssetSourceRepository(session)
        self.marks = AnnotationMarkRepository(session)

    async def workspace(self) -> Workspace:
        """
        The workspace of the route or tool call.
        """

        return await current_workspace(self.session)

    async def owned(self, asset_id: int) -> ResearchAsset:
        """
        An asset of a workspace.

        Raises:
            NotFoundError: It does not exist.
        """

        asset = await self.assets.get(asset_id)

        if asset is None:
            raise NotFoundError('Asset', asset_id)

        return asset

    async def changed(self, action: str, ids: List[int]) -> None:
        """
        Announce created or changed assets (ids and counts only).
        """

        if not ids:
            return

        data: Dict[str, Any] = {'action': action, 'count': len(ids), 'ids': ids[:EVENT_IDS]}

        await self.announce(UPDATED_EVENT, data)

    async def deleted(self, asset_id: int) -> None:
        """
        Announce a deleted asset.
        """

        await self.announce(DELETED_EVENT, {'id': asset_id})
