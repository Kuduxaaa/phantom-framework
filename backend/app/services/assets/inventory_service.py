"""
The inventory: list, counts, read, manual entry, review, custom fields,
notes and deletion.

Review decisions, custom fields and deletion are the user's: agent
calls are refused. Agents propose assets (`create`), which always land
in the review queue as `discovered`, with actor `agent`.
"""

from datetime import datetime, timezone
from typing import Optional

from app.core.assets.limits import MAX_EVENTS_PER_ASSET, MAX_PAGE
from app.core.assets.structure import with_parents
from app.core.assets.types import Actor, AssetType, EventKind, ReviewState, SourceKind
from app.core.assets.values import parse_value
from app.core.exceptions import InvalidValueError, PermissionDeniedError
from app.core.redaction import in_agent_call
from app.models import AnnotationKind, AssetEvent, ResearchAsset
from app.repositories import AnnotationRepository, AssetFilter
from app.schemas.annotations import AnnotationUpsert
from app.schemas.assets import AssetCounts, AssetCreate, AssetDetail, AssetPage, AssetUpdate, BulkResult, BulkReview, ObservationPage
from app.services.annotations import AnnotationServices
from app.services.assets.access import current_actor, decode_cursor, encode_cursor, utc
from app.services.assets.detail import AssetDetailReader
from app.services.assets.views import by_object, summary
from app.services.assets.records import Source
from app.services.assets.writer import AssetWriter


SORT_COLUMNS = {
    'last_seen':    'last_seen_at',
    'first_seen':   'first_seen_at',
    'value':        'value',
    'confidence':   'confidence',
    'observations': 'observation_count',
}
"""
Sort name -> the attribute its cursor is made of.
"""


def user_only(action: str) -> None:
    """
    Refuse an action inside an agent call.

    Raises:
        PermissionDeniedError: The caller is an agent.
    """

    if in_agent_call():
        raise PermissionDeniedError(f'{action} is a decision for the user; agents can propose assets and annotate them', details={'action': action})


class AssetInventoryService(AssetDetailReader):
    """
    Asset use cases shared by REST and MCP.
    """

    async def list(
        self,
        vault_id: int,
        criteria: AssetFilter,
        sort:     str = 'last_seen',
        cursor:   Optional[str] = None,
        limit:    int = 100,
    ) -> AssetPage:
        """
        One page of the filtered inventory with the filter's total.

        Raises:
            NotFoundError: The vault does not exist.
            InvalidValueError: The cursor is not valid.
        """

        await self.vault(vault_id)

        limit = max(1, min(limit, MAX_PAGE))
        rows = await self.assets.page(vault_id, criteria, sort, decode_cursor(cursor), limit + 1)
        more = len(rows) > limit
        rows = rows[:limit]
        annotations = by_object(await AnnotationRepository(self.session).for_objects(vault_id, AnnotationKind.ASSET, [row.id for row in rows]))
        findings = await self.assets.finding_counts([row.id for row in rows])
        items = [summary(row, annotations.get(row.id), findings.get(row.id, 0)) for row in rows]
        next_cursor = None

        if more and rows:
            next_cursor = encode_cursor(getattr(rows[-1], SORT_COLUMNS.get(sort, 'last_seen_at')), rows[-1].id)

        return AssetPage(items=items, total=await self.assets.total(vault_id, criteria), next_cursor=next_cursor)

    async def counts(self, vault_id: int) -> AssetCounts:
        """
        Counts by type, review and scope, and the sync state.
        """

        await self.vault(vault_id)

        state = await self.sources.peek_state(vault_id)
        watermark = int(state.flow_watermark) if state else 0
        by_type = await self.assets.grouped(vault_id, ResearchAsset.asset_type)

        return AssetCounts(
            total          = sum(by_type.values()),
            by_type        = by_type,
            by_review      = await self.assets.grouped(vault_id, ResearchAsset.review),
            by_scope       = await self.assets.grouped(vault_id, ResearchAsset.scope),
            inactive       = await self.assets.count(ResearchAsset.vault_id == vault_id, ResearchAsset.active.is_(False)),
            pending_flows  = await self.sources.pending_flows(vault_id, watermark),
            flow_watermark = watermark,
            synced_at      = utc(state.synced_at) if state and state.synced_at else None,
            rebuilt_at     = utc(state.rebuilt_at) if state and state.rebuilt_at else None,
        )

    async def get(self, vault_id: int, asset_id: int) -> AssetDetail:
        """
        One asset in full.
        """

        return await self.detail(await self.owned(vault_id, asset_id))

    async def observations_of(self, vault_id: int, asset_id: int, cursor: Optional[str], limit: int, kind: Optional[str]) -> ObservationPage:
        """
        A page of an asset's observations.
        """

        return await self.observation_page(await self.owned(vault_id, asset_id), cursor, limit, kind)

    async def create(self, vault_id: int, payload: AssetCreate) -> AssetDetail:
        """
        Add an asset by hand (user) or propose one (agent). An asset that
        exists gains a manual or agent observation and keeps its review.

        Raises:
            InvalidValueError: The value does not describe the type.
        """

        vault = await self.vault(vault_id)
        actor = current_actor()

        try:
            draft = parse_value(AssetType(payload.type), payload.value, payload.model_dump(include={'method', 'name', 'location', 'kind', 'title'}, exclude_none=True))

        except ValueError as error:
            raise InvalidValueError(str(error), details={'field': 'value'}) from error

        review = ReviewState(payload.review or 'accepted') if actor == Actor.USER else ReviewState.DISCOVERED
        kind = SourceKind.AGENT if actor == Actor.AGENT else SourceKind.MANUAL
        source = Source(kind, kind.value, None, datetime.now(timezone.utc))
        writer = AssetWriter(self.session, vault_id, vault.scope, actor=actor, review=review)
        stats = await writer.write([(source, with_parents(draft))])
        asset = writer.resolved.get(draft.identity)

        if asset is None:
            raise InvalidValueError('The workspace holds the most assets it may keep', details={'skipped': stats.skipped_limit})

        if payload.custom_fields and actor == Actor.USER:
            asset.custom_fields = dict(payload.custom_fields)

        await self.commit()

        if payload.note and actor == Actor.USER:
            await self.annotate(vault_id, asset.id, payload.note)

        await self.changed(vault_id, 'created' if stats.created_ids else 'observed', sorted(stats.created_ids or [asset.id]))

        return await self.get(vault_id, asset.id)

    async def update(self, vault_id: int, asset_id: int, payload: AssetUpdate) -> AssetDetail:
        """
        Review an asset, replace its custom fields, set its note or record
        whether its ownership was verified.

        Raises:
            PermissionDeniedError: Called by an agent.
        """

        user_only('Changing an asset')

        asset = await self.owned(vault_id, asset_id)
        given = payload.model_fields_set

        if payload.review is not None and payload.review != asset.review:
            self.session.add(AssetEvent(asset_id=asset.id, vault_id=vault_id, kind=EventKind.REVIEWED.value, actor='user', details={'from': asset.review, 'to': payload.review}))
            asset.review = payload.review
            asset.reviewed_at = datetime.now(timezone.utc)

        if 'custom_fields' in given and payload.custom_fields is not None and payload.custom_fields != (asset.custom_fields or {}):
            self.session.add(AssetEvent(asset_id=asset.id, vault_id=vault_id, kind=EventKind.EDITED.value, actor='user', details={'fields': sorted(payload.custom_fields)[:32]}))
            asset.custom_fields = dict(payload.custom_fields)

        if payload.ownership is not None and (payload.ownership, payload.ownership_method, payload.ownership_note) != (asset.ownership, asset.ownership_method, asset.ownership_note):
            self.session.add(AssetEvent(asset_id=asset.id, vault_id=vault_id, kind=EventKind.EDITED.value, actor='user', details={'ownership': payload.ownership, 'method': payload.ownership_method, 'from': asset.ownership}))
            asset.ownership = payload.ownership
            asset.ownership_method = payload.ownership_method if payload.ownership != 'unverified' else None
            asset.ownership_note = payload.ownership_note or None
            asset.ownership_at = datetime.now(timezone.utc)

        await self.session.flush()
        await self.events.prune([asset.id], MAX_EVENTS_PER_ASSET)
        await self.commit()

        if 'note' in given:
            await self.annotate(vault_id, asset.id, payload.note)

        await self.changed(vault_id, 'updated', [asset.id])

        return await self.get(vault_id, asset.id)

    async def annotate(self, vault_id: int, asset_id: int, note: Optional[str]) -> None:
        """
        Set the asset's annotation note through the annotation service.
        """

        await AnnotationServices(self.session, self.bus).annotations.set(vault_id, AnnotationKind.ASSET, asset_id, AnnotationUpsert(note=note or None))

    async def review(self, vault_id: int, payload: BulkReview) -> BulkResult:
        """
        One review decision for many assets; ids of other vaults are
        ignored.

        Raises:
            PermissionDeniedError: Called by an agent.
        """

        user_only('Reviewing assets')

        await self.vault(vault_id)

        changed = await self.assets.set_review(vault_id, payload.ids, payload.review, datetime.now(timezone.utc))

        self.session.add_all([
            AssetEvent(asset_id=asset_id, vault_id=vault_id, kind=EventKind.REVIEWED.value, actor='user', details={'from': previous, 'to': payload.review})
            for asset_id, previous in changed
        ])

        await self.session.flush()
        await self.events.prune([asset_id for asset_id, _ in changed], MAX_EVENTS_PER_ASSET)
        await self.commit()

        ids = [asset_id for asset_id, _ in changed]

        await self.changed(vault_id, 'reviewed', ids)

        return BulkResult(updated=len(ids), ids=ids)

    async def delete(self, vault_id: int, asset_id: int) -> None:
        """
        Delete an asset with its observations, edges, history and
        annotation. A later sync recreates it if evidence still shows
        it; ignore it instead to keep it out of the way.

        Raises:
            PermissionDeniedError: Called by an agent.
        """

        user_only('Deleting an asset')

        asset = await self.owned(vault_id, asset_id)

        await AnnotationRepository(self.session).forget(AnnotationKind.ASSET, [asset.id])
        await self.assets.delete(asset)
        await self.commit()
        await self.deleted(vault_id, asset_id)
